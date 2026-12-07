"""ERC-8004 identity and reputation registries: an in-memory copy and a client for the real ones.

`MemoryRegistry` reproduces the rules of the official contracts that matter here: agent ids count
from 0, `agentWallet` starts as the owner, the owner cannot rate its own agent, `valueDecimals` is
at most 18, `getSummary` needs an explicit client list and averages in WAD at the most common
precision. It keeps the fields the contract only emits (endpoint, feedback URI and hash), as an
indexer would. Simulations and offline demos use it; `ChainRegistry` talks to Base Sepolia with
the official ABIs and has the same methods.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Protocol

# Registry transactions also emit ERC-721 and metadata events; skip those quietly.
from web3.logs import DISCARD

from agenteconomy import chain

MAX_ABS_VALUE = 10**38


class RegistryError(Exception):
    """What the contract would revert with."""


@dataclass(frozen=True)
class Feedback:
    agent_id: int
    client: str
    index: int  # 1-based, per (agent, client), as on chain
    value: int
    value_decimals: int = 0
    tag1: str = ""
    tag2: str = ""
    endpoint: str = ""
    feedback_uri: str = ""
    feedback_hash: bytes = b"\x00" * 32
    revoked: bool = False
    block: int = 0  # when it was given: block number on chain, `MemoryRegistry.clock` offline

    @property
    def score(self) -> float:
        return self.value / 10**self.value_decimals


class Registry(Protocol):
    def register(self, owner: str, agent_uri: str) -> int: ...
    def owner_of(self, agent_id: int) -> str: ...
    def agent_wallet(self, agent_id: int) -> str: ...
    def agent_uri(self, agent_id: int) -> str: ...
    def give_feedback(self, client: str, agent_id: int, value: int, value_decimals: int = 0,
                      tag1: str = "", tag2: str = "", endpoint: str = "", feedback_uri: str = "",
                      feedback_hash: bytes = b"\x00" * 32) -> Feedback: ...  # fmt: skip
    def clients(self, agent_id: int) -> list[str]: ...
    def feedback(self, agent_id: int) -> list[Feedback]: ...
    def summary(
        self, agent_id: int, clients: list[str], tag1: str = "", tag2: str = ""
    ) -> tuple[int, float]: ...


@dataclass
class _Agent:
    owner: str
    uri: str
    wallet: str


@dataclass
class MemoryRegistry:
    agents: list[_Agent] = field(default_factory=list)
    clock: int = 0  # stands in for the block number; simulations advance it each round
    _feedback: dict[int, dict[str, list[Feedback]]] = field(default_factory=dict)

    def register(self, owner: str, agent_uri: str) -> int:
        self.agents.append(_Agent(owner.lower(), agent_uri, owner.lower()))
        return len(self.agents) - 1

    def _agent(self, agent_id: int) -> _Agent:
        if not 0 <= agent_id < len(self.agents):
            raise RegistryError(f"ERC721NonexistentToken({agent_id})")
        return self.agents[agent_id]

    def owner_of(self, agent_id: int) -> str:
        return self._agent(agent_id).owner

    def agent_wallet(self, agent_id: int) -> str:
        return self._agent(agent_id).wallet

    def agent_uri(self, agent_id: int) -> str:
        return self._agent(agent_id).uri

    def give_feedback(
        self,
        client: str,
        agent_id: int,
        value: int,
        value_decimals: int = 0,
        tag1: str = "",
        tag2: str = "",
        endpoint: str = "",
        feedback_uri: str = "",
        feedback_hash: bytes = b"\x00" * 32,
    ) -> Feedback:
        if value_decimals > 18:
            raise RegistryError("too many decimals")
        if abs(value) > MAX_ABS_VALUE:
            raise RegistryError("value too large")
        if self._agent(agent_id).owner == client.lower():
            raise RegistryError("Self-feedback not allowed")
        given = self._feedback.setdefault(agent_id, {}).setdefault(client.lower(), [])
        entry = Feedback(
            agent_id, client.lower(), len(given) + 1, value, value_decimals,
            tag1, tag2, endpoint, feedback_uri, feedback_hash, block=self.clock,
        )  # fmt: skip
        given.append(entry)
        return entry

    def clients(self, agent_id: int) -> list[str]:
        return list(self._feedback.get(agent_id, {}))

    def feedback(self, agent_id: int) -> list[Feedback]:
        return [f for given in self._feedback.get(agent_id, {}).values() for f in given]

    def summary(
        self, agent_id: int, clients: list[str], tag1: str = "", tag2: str = ""
    ) -> tuple[int, float]:
        if not clients:
            raise RegistryError("clientAddresses required")
        wanted = {c.lower() for c in clients}
        rows = [
            f
            for f in self.feedback(agent_id)
            if f.client in wanted
            and not f.revoked
            and (not tag1 or f.tag1 == tag1)
            and (not tag2 or f.tag2 == tag2)
        ]
        return summarize(rows)


def summarize(rows: list[Feedback]) -> tuple[int, float]:
    """The contract's `getSummary`: WAD average, truncated to the most common precision."""
    if not rows:
        return 0, 0.0
    total = sum(f.value * 10 ** (18 - f.value_decimals) for f in rows)
    counts = Counter(f.value_decimals for f in rows)
    mode = min(d for d, n in counts.items() if n == max(counts.values()))
    average = int(total / len(rows))  # Solidity division truncates toward zero
    value = int(average / 10 ** (18 - mode))
    return len(rows), value / 10**mode


class ChainRegistry:
    """The official registries on Base Sepolia. Writes need a funded testnet account."""

    def __init__(
        self,
        w3: Any,
        account: Any = None,
        from_block: int | None = None,
        lookback_blocks: int = 200_000,
        log_chunk: int = 50_000,
    ):
        """`from_block` bounds the event scan; unset, it is `lookback_blocks` (~4.6 days) back."""
        self.w3 = w3
        self.account = account
        self.from_block = from_block
        self.lookback_blocks = lookback_blocks
        self.log_chunk = log_chunk
        self.identity = w3.eth.contract(chain.IDENTITY_REGISTRY, abi=chain.abi("IdentityRegistry"))
        self.reputation = w3.eth.contract(
            chain.REPUTATION_REGISTRY, abi=chain.abi("ReputationRegistry")
        )

    @classmethod
    def connect(cls, rpc_url: str = chain.RPC_URL, private_key: str | None = None, **kw: Any):
        from eth_account import Account
        from web3 import Web3

        w3 = Web3(Web3.HTTPProvider(rpc_url))
        return cls(w3, Account.from_key(private_key) if private_key else None, **kw)

    def _send(self, fn: Any) -> Any:
        if self.account is None:
            raise RegistryError("This registry client has no account; writes need a private key.")
        chain_id = self.w3.eth.chain_id
        if chain_id != chain.CHAIN_ID:
            raise RegistryError(f"Refusing to send on chain {chain_id}: Base Sepolia only.")
        tx = fn.build_transaction(
            {
                "from": self.account.address,
                "nonce": self.w3.eth.get_transaction_count(self.account.address, "pending"),
                "chainId": chain_id,
            }
        )
        signed = self.account.sign_transaction(tx)
        receipt = self.w3.eth.wait_for_transaction_receipt(
            self.w3.eth.send_raw_transaction(signed.raw_transaction), timeout=120
        )
        if receipt.status != 1:
            raise RegistryError(f"transaction reverted: {receipt.transactionHash.hex()}")
        return receipt

    def register(self, owner: str, agent_uri: str) -> int:
        if self.account is None or owner.lower() != self.account.address.lower():
            raise RegistryError("On chain, the owner is whoever sends the register transaction.")
        receipt = self._send(self.identity.functions.register(agent_uri))
        (event,) = self.identity.events.Registered().process_receipt(receipt, errors=DISCARD)
        return int(event.args.agentId)

    def owner_of(self, agent_id: int) -> str:
        return self.identity.functions.ownerOf(agent_id).call().lower()

    def agent_wallet(self, agent_id: int) -> str:
        return self.identity.functions.getAgentWallet(agent_id).call().lower()

    def agent_uri(self, agent_id: int) -> str:
        return self.identity.functions.tokenURI(agent_id).call()

    def give_feedback(
        self,
        client: str,
        agent_id: int,
        value: int,
        value_decimals: int = 0,
        tag1: str = "",
        tag2: str = "",
        endpoint: str = "",
        feedback_uri: str = "",
        feedback_hash: bytes = b"\x00" * 32,
    ) -> Feedback:
        if self.account is None or client.lower() != self.account.address.lower():
            raise RegistryError("On chain, the client is whoever sends the feedback transaction.")
        fn = self.reputation.functions.giveFeedback(
            agent_id, value, value_decimals, tag1, tag2, endpoint, feedback_uri, feedback_hash
        )
        (event,) = self.reputation.events.NewFeedback().process_receipt(
            self._send(fn), errors=DISCARD
        )
        return _feedback_from_event(event)

    def clients(self, agent_id: int) -> list[str]:
        return [c.lower() for c in self.reputation.functions.getClients(agent_id).call()]

    def feedback(self, agent_id: int) -> list[Feedback]:
        """Every feedback with its URI and hash, which only the `NewFeedback` events carry."""
        filters = {"agentId": agent_id}
        rows = [
            _feedback_from_event(e) for e in self._logs(self.reputation.events.NewFeedback, filters)
        ]
        revoked = {
            (e.args.clientAddress.lower(), int(e.args.feedbackIndex))
            for e in self._logs(self.reputation.events.FeedbackRevoked, filters)
        }
        return [Feedback(**{**f.__dict__, "revoked": (f.client, f.index) in revoked}) for f in rows]

    def _logs(
        self,
        event: Any,
        filters: dict[str, Any],
        start: int | None = None,
        head: int | None = None,
    ) -> list[Any]:
        """Events in windows of `log_chunk` blocks, halving a window the RPC refuses."""
        head = self.w3.eth.block_number if head is None else head
        if start is None:
            start = (
                self.from_block
                if self.from_block is not None
                else max(0, head - self.lookback_blocks)
            )
        out: list[Any] = []
        chunk = self.log_chunk
        while start <= head:
            end = min(head, start + chunk - 1)
            try:
                out += event().get_logs(from_block=start, to_block=end, argument_filters=filters)
            except Exception:
                if chunk <= 500:
                    raise
                chunk //= 2
                continue
            start = end + 1
        return out

    def summary(
        self, agent_id: int, clients: list[str], tag1: str = "", tag2: str = ""
    ) -> tuple[int, float]:
        if not clients:
            raise RegistryError("clientAddresses required")
        from web3 import Web3

        count, value, decimals = self.reputation.functions.getSummary(
            agent_id, [Web3.to_checksum_address(c) for c in clients], tag1, tag2
        ).call()
        return int(count), value / 10**decimals


def _feedback_from_event(event: Any) -> Feedback:
    a = event.args
    return Feedback(
        agent_id=int(a.agentId),
        client=a.clientAddress.lower(),
        index=int(a.feedbackIndex),
        value=int(a.value),
        value_decimals=int(a.valueDecimals),
        tag1=a.tag1,
        tag2=a.tag2,
        endpoint=a.endpoint,
        feedback_uri=a.feedbackURI,
        feedback_hash=bytes(a.feedbackHash),
        block=int(event.get("blockNumber") or 0),
    )
