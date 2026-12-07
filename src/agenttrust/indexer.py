"""A small SQLite indexer for ERC-8004 events, so scores do not rescan the chain every time.

Feedback URIs and hashes, revocations and validation URIs exist only in events, and public RPCs cap
how many blocks one `eth_getLogs` may cover. `Indexer.sync` scans each watched agent's events from
where its last sync stopped (or `start_block`) to the latest block minus `confirmations`, in the
same halving windows as `ChainRegistry`, and stores them. `IndexedRegistry` and
`IndexedValidation` answer the read methods from the store, falling back to the chain for state
the contracts keep (owner, wallet, URI, summaries).

Everything written is public chain data; the file holds no keys.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from agenteconomy import chain
from agenteconomy.registry import ChainRegistry, Feedback, _feedback_from_event
from agenteconomy.validation import ChainValidation, Validation, _from_response

SCHEMA = """
CREATE TABLE IF NOT EXISTS synced (agent_id INTEGER PRIMARY KEY, block INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS feedback (
    agent_id INTEGER, client TEXT, idx INTEGER, value TEXT, decimals INTEGER, tag1 TEXT,
    tag2 TEXT, endpoint TEXT, uri TEXT, hash BLOB, block INTEGER, tx TEXT,
    PRIMARY KEY (agent_id, client, idx));
CREATE TABLE IF NOT EXISTS revoked (
    agent_id INTEGER, client TEXT, idx INTEGER, PRIMARY KEY (agent_id, client, idx));
CREATE TABLE IF NOT EXISTS validation (
    request_hash BLOB PRIMARY KEY, agent_id INTEGER, validator TEXT, request_uri TEXT,
    response INTEGER, response_uri TEXT, response_hash BLOB, tag TEXT, block INTEGER);
"""


class Indexer:
    def __init__(
        self,
        registry: ChainRegistry,
        path: str | Path = "runs/index.sqlite",
        validation: ChainValidation | None = None,
        start_block: int = chain.INDEX_FROM_BLOCK,
        confirmations: int = 2,
    ):
        self.registry = registry
        self.validation = validation
        self.start_block = start_block
        self.confirmations = confirmations
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def synced_block(self, agent_id: int) -> int | None:
        row = self.db.execute("SELECT block FROM synced WHERE agent_id = ?", (agent_id,)).fetchone()
        return row[0] if row else None

    def sync(self, agent_ids: list[int]) -> dict[int, int]:
        """Index new events of these agents; returns how many events each one added."""
        head = self.registry.w3.eth.block_number - self.confirmations
        added = {}
        for agent_id in agent_ids:
            last = self.synced_block(agent_id)
            start = self.start_block if last is None else last + 1
            if start > head:
                added[agent_id] = 0
                continue
            added[agent_id] = self._sync_one(agent_id, start, head)
        return added

    def _sync_one(self, agent_id: int, start: int, head: int) -> int:
        rep, f = self.registry.reputation.events, {"agentId": agent_id}
        new = self.registry._logs(rep.NewFeedback, f, start, head)
        revoked = self.registry._logs(rep.FeedbackRevoked, f, start, head)
        requests, responses = [], []
        if self.validation is not None:
            ev = self.validation.contract.events
            first = max(start, chain.VALIDATION_REGISTRY_BLOCK)
            if first <= head:
                requests = self.registry._logs(ev.ValidationRequest, f, first, head)
                responses = self.registry._logs(ev.ValidationResponse, f, first, head)
        with self.db:
            for e in new:
                fb = _feedback_from_event(e)
                self.db.execute(
                    "INSERT OR REPLACE INTO feedback VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (fb.agent_id, fb.client, fb.index, str(fb.value), fb.value_decimals, fb.tag1,
                     fb.tag2, fb.endpoint, fb.feedback_uri, fb.feedback_hash, fb.block,
                     "0x" + bytes(e.transactionHash).hex()),
                )  # fmt: skip
            for e in revoked:
                self.db.execute(
                    "INSERT OR IGNORE INTO revoked VALUES (?,?,?)",
                    (agent_id, e.args.clientAddress.lower(), int(e.args.feedbackIndex)),
                )
            for e in requests:
                self.db.execute(
                    "INSERT OR IGNORE INTO validation (request_hash, agent_id, validator, "
                    "request_uri, block) VALUES (?,?,?,?,?)",
                    (bytes(e.args.requestHash), agent_id, e.args.validatorAddress.lower(),
                     e.args.requestURI, int(e.blockNumber)),
                )  # fmt: skip
            for e in sorted(responses, key=lambda e: (e.blockNumber, e.logIndex)):
                v = _from_response(e, "")
                self.db.execute(
                    "UPDATE validation SET response=?, response_uri=?, response_hash=?, tag=?, "
                    "block=? WHERE request_hash=?",
                    (v.response, v.response_uri, v.response_hash, v.tag, v.block, v.request_hash),
                )
            self.db.execute("INSERT OR REPLACE INTO synced VALUES (?, ?)", (agent_id, head))
        return len(new) + len(revoked) + len(requests) + len(responses)

    def feedback(self, agent_id: int) -> list[Feedback]:
        revoked = {
            (c, i)
            for c, i in self.db.execute(
                "SELECT client, idx FROM revoked WHERE agent_id = ?", (agent_id,)
            )
        }
        rows = self.db.execute(
            "SELECT agent_id, client, idx, value, decimals, tag1, tag2, endpoint, uri, hash, block "
            "FROM feedback WHERE agent_id = ? ORDER BY block, client, idx",
            (agent_id,),
        )
        return [
            Feedback(a, c, i, int(v), d, t1, t2, ep, uri, bytes(h), (c, i) in revoked, blk)
            for a, c, i, v, d, t1, t2, ep, uri, h, blk in rows
        ]

    def transactions(self, agent_id: int) -> dict[tuple[str, int], str]:
        """(client, index) -> the feedback transaction, for links."""
        rows = self.db.execute(
            "SELECT client, idx, tx FROM feedback WHERE agent_id = ?", (agent_id,)
        )
        return {(c, i): tx for c, i, tx in rows}

    def validations(self, agent_id: int) -> list[Validation]:
        rows = self.db.execute(
            "SELECT request_hash, agent_id, validator, request_uri, response, response_uri, "
            "response_hash, tag, block FROM validation WHERE agent_id = ? ORDER BY block",
            (agent_id,),
        )
        return [
            Validation(
                bytes(h),
                a,
                val,
                ru or "",
                resp,
                rsu or "",
                bytes(rh or b"\x00" * 32),
                tag or "",
                blk,
            )
            for h, a, val, ru, resp, rsu, rh, tag, blk in rows
        ]


class IndexedRegistry:
    """`Registry` reads from the index; identity state still comes from the chain."""

    def __init__(self, indexer: Indexer):
        self.indexer = indexer
        self.chain = indexer.registry

    def owner_of(self, agent_id: int) -> str:
        return self.chain.owner_of(agent_id)

    def agent_wallet(self, agent_id: int) -> str:
        return self.chain.agent_wallet(agent_id)

    def agent_uri(self, agent_id: int) -> str:
        return self.chain.agent_uri(agent_id)

    def feedback(self, agent_id: int) -> list[Feedback]:
        return self.indexer.feedback(agent_id)

    def clients(self, agent_id: int) -> list[str]:
        return list(dict.fromkeys(f.client for f in self.feedback(agent_id)))

    def summary(self, agent_id: int, clients: list[str], tag1: str = "", tag2: str = "") -> Any:
        return self.chain.summary(agent_id, clients, tag1, tag2)


class IndexedValidation:
    def __init__(self, indexer: Indexer):
        self.indexer = indexer

    def validations(self, agent_id: int) -> list[Validation]:
        return self.indexer.validations(agent_id)
