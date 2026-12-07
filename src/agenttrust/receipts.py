"""Check a feedback's proof of payment: did this client really pay this agent, once per review?

A `PaymentLookup` answers "what did transaction X move, from whom, to whom?". `Ledger` answers from
settlements it was told about (the simulation, and the offline demo, where the local facilitator
settles nothing on chain). `ChainLookup` reads the USDC `Transfer` log of the transaction on Base
Sepolia, which is what an x402 exact payment (EIP-3009 `transferWithAuthorization`) leaves behind.

`verify` accepts a feedback only if its file decodes and matches the on-chain hash, names the same
agent and client, and its transaction moved at least `min_usd` from that client to the agent's
wallet. Each transaction backs one review at most.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Protocol

from agenteconomy import chain
from agenteconomy.feedback import decode
from agenteconomy.registry import Feedback

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
TX_HASH = re.compile(r"0x[0-9a-f]{64}")


@dataclass(frozen=True)
class Payment:
    tx_hash: str
    payer: str
    payee: str
    usd: float


class PaymentLookup(Protocol):
    def payment(self, tx_hash: str, payer: str, payee: str) -> Payment | None: ...


@dataclass
class Ledger:
    """Settlements known locally. `record` returns the transaction id it stored."""

    payments: dict[str, Payment] = field(default_factory=dict)

    def record(self, tx_hash: str, payer: str, payee: str, usd: float) -> str:
        self.payments[tx_hash.lower()] = Payment(tx_hash.lower(), payer.lower(), payee.lower(), usd)
        return tx_hash.lower()

    def payment(self, tx_hash: str, payer: str, payee: str) -> Payment | None:
        p = self.payments.get(tx_hash.lower())
        if p is None or p.payer != payer.lower() or p.payee != payee.lower():
            return None
        return p

    def spend_by(self, payer: str) -> dict[str, float]:
        """USD this payer sent to each payee."""
        out: dict[str, float] = {}
        for p in self.payments.values():
            if p.payer == payer.lower():
                out[p.payee] = out.get(p.payee, 0.0) + p.usd
        return out


class ChainLookup:
    """Reads USDC transfers on Base Sepolia from transaction receipts."""

    def __init__(self, w3: Any, token: str = chain.USDC, decimals: int = chain.USDC_DECIMALS):
        self.w3 = w3
        self.token = token.lower()
        self.decimals = decimals

    def payment(self, tx_hash: str, payer: str, payee: str) -> Payment | None:
        try:
            receipt = self.w3.eth.get_transaction_receipt(tx_hash)
        except Exception:
            return None
        if receipt.status != 1:
            return None
        units = 0
        for log in receipt.logs:
            topics = [t.hex() if isinstance(t, bytes) else str(t) for t in log.topics]
            if log.address.lower() != self.token or len(topics) != 3:
                continue
            if _norm(topics[0]) != TRANSFER_TOPIC:
                continue
            if (
                _topic_address(topics[1]) == payer.lower()
                and _topic_address(topics[2]) == payee.lower()
            ):
                data = log.data.hex() if isinstance(log.data, bytes) else str(log.data)
                units += int(data.removeprefix("0x") or "0", 16)
        if not units:
            return None
        return Payment(tx_hash.lower(), payer.lower(), payee.lower(), units / 10**self.decimals)


def _norm(topic: str) -> str:
    return "0x" + topic.lower().removeprefix("0x")


def _topic_address(topic: str) -> str:
    return "0x" + _norm(topic)[-40:]


@dataclass(frozen=True)
class Verified:
    feedback: Feedback
    payment: Payment


@dataclass
class Verdicts:
    accepted: list[Verified] = field(default_factory=list)
    rejected: list[tuple[Feedback, str]] = field(default_factory=list)


class ReceiptChecker:
    """Checks feedback one row at a time and remembers verdicts, so rescoring stays cheap."""

    def __init__(self, lookup: PaymentLookup, min_usd: float = 0.0):
        self.lookup = lookup
        self.min_usd = min_usd
        self._used: set[str] = set()
        self._seen: dict[tuple[int, str, int], Verified | str] = {}

    def check(self, f: Feedback, wallet: str) -> Verified | str:
        """A `Verified` if the review is paid for, else the reason it is not."""
        key = (f.agent_id, f.client, f.index)
        if key not in self._seen or f.revoked:
            self._seen[key] = self._check(f, wallet)
        return self._seen[key]

    def _check(self, f: Feedback, wallet: str) -> Verified | str:
        if f.revoked:
            return "revoked"
        file = decode(f.feedback_uri, f.feedback_hash)
        if file is None:
            return "no feedback file, or it does not match feedbackHash"
        client = f"{chain.NETWORK}:{f.client.lower()}"
        if file.agent_id != f.agent_id or file.client_address.lower() != client:
            return "file names another agent or client"
        proof = file.proof_of_payment
        if proof is None:
            return "no proofOfPayment"
        tx = proof.tx_hash.lower()
        if not TX_HASH.fullmatch(tx):
            return "proofOfPayment txHash is not a transaction hash"
        if tx in self._used:
            return "payment already backs another review"
        payment = self.lookup.payment(tx, f.client, wallet)
        if payment is None:
            return "no payment from this client to the agent's wallet in that transaction"
        if payment.usd < self.min_usd:
            return f"payment ${payment.usd} below ${self.min_usd}"
        self._used.add(tx)
        return Verified(f, payment)


def verify(
    rows: list[Feedback], wallet: str, lookup: PaymentLookup, min_usd: float = 0.0
) -> Verdicts:
    """Split feedback for one agent (whose payment wallet is `wallet`) into paid-for and not."""
    out = Verdicts()
    checker = ReceiptChecker(lookup, min_usd)
    for f in sorted(rows, key=lambda r: (r.client, r.index)):
        verdict = checker.check(f, wallet)
        if isinstance(verdict, Verified):
            out.accepted.append(verdict)
        else:
            out.rejected.append((f, verdict))
    return out
