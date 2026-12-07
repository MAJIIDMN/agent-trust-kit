"""Turn ERC-8004 feedback into one trust score per agent, three ways.

- `naive`: the mean of every feedback, what `getSummary` over `getClients` returns. Anyone can
  rate, so a sybil swarm sets the score for free.
- `receipts`: only feedback backed by a verified x402 payment from the rater to the agent's wallet,
  one review per payment and one vote per rater, shrunk toward a neutral prior so a handful of
  reviews cannot dominate.
  Fake reviews now cost a purchase, but an attacker who owns the agent gets that money back
  (wash trading).
- `reviewers`: `receipts`, with each review weighted by the rater's credibility: verified money it
  paid to *other* agents, up to `credibility_usd`. Wash payments to the attacker's own agent earn
  nothing; credibility has to be bought from third parties, which costs real money.

All three read only what the registry exposes (feedback, its files and the payments they cite), so
anyone can recompute them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from agenteconomy.receipts import PaymentLookup, ReceiptChecker, Verified
from agenteconomy.registry import Registry

Method = Literal["naive", "receipts", "reviewers"]
METHODS: tuple[Method, ...] = ("naive", "receipts", "reviewers")


@dataclass(frozen=True)
class Score:
    agent_id: int
    value: float  # 0-100
    reviews: int  # feedback that counted
    weight: float  # total weight behind `value`, prior excluded


class TrustScorer:
    def __init__(
        self,
        registry: Registry,
        lookup: PaymentLookup,
        method: Method = "reviewers",
        prior_mean: float = 50.0,
        prior_weight: float = 3.0,
        credibility_usd: float = 0.003,
    ):
        self.registry = registry
        self.method = method
        self.prior_mean = prior_mean
        self.prior_weight = prior_weight
        self.credibility_usd = credibility_usd
        self.checker = ReceiptChecker(lookup)

    def scores(self, agent_ids: list[int]) -> dict[int, Score]:
        if self.method == "naive":
            return {a: self._naive(a) for a in agent_ids}
        verified = {a: self._verified(a) for a in agent_ids}
        if self.method == "receipts":
            return {a: self._weighted(a, [(v, 1.0) for v in rows]) for a, rows in verified.items()}
        paid_to_others = self._paid_to_others(verified)
        return {
            a: self._weighted(
                a,
                [
                    (
                        v,
                        min(
                            1.0,
                            paid_to_others.get((v.feedback.client, a), 0.0) / self.credibility_usd,
                        ),
                    )
                    for v in rows
                ],
            )
            for a, rows in verified.items()
        }

    def _naive(self, agent_id: int) -> Score:
        rows = [f for f in self.registry.feedback(agent_id) if not f.revoked]
        if not rows:
            return Score(agent_id, self.prior_mean, 0, 0.0)
        return Score(agent_id, sum(f.score for f in rows) / len(rows), len(rows), float(len(rows)))

    def _verified(self, agent_id: int) -> list[Verified]:
        wallet = self.registry.agent_wallet(agent_id)
        out = []
        for f in self.registry.feedback(agent_id):
            verdict = self.checker.check(f, wallet)
            if isinstance(verdict, Verified):
                out.append(verdict)
        return out

    def _paid_to_others(self, verified: dict[int, list[Verified]]) -> dict[tuple[str, int], float]:
        """(client, agent) -> verified USD the client paid to agents with other owners."""
        owners = {a: self.registry.owner_of(a) for a in verified}
        spent: dict[str, dict[str, float]] = {}
        for a, rows in verified.items():
            for v in rows:
                by_owner = spent.setdefault(v.feedback.client, {})
                by_owner[owners[a]] = by_owner.get(owners[a], 0.0) + v.payment.usd
        return {
            (client, a): sum(usd for owner, usd in by_owner.items() if owner != owners[a])
            for client, by_owner in spent.items()
            for a in verified
        }

    def _weighted(self, agent_id: int, rows: list[tuple[Verified, float]]) -> Score:
        # One vote per rater: its paid-for reviews of this agent are averaged first, so a wallet
        # that buys and rates every round gains no more say than one that rated once.
        by_client: dict[str, tuple[list[float], float]] = {}
        for v, w in rows:
            scores, _ = by_client.get(v.feedback.client, ([], 0.0))
            scores.append(v.feedback.score)
            by_client[v.feedback.client] = (
                scores,
                max(w, by_client.get(v.feedback.client, ([], 0.0))[1]),
            )
        weight = sum(w for _, w in by_client.values())
        total = sum(sum(s) / len(s) * w for s, w in by_client.values())
        value = (total + self.prior_mean * self.prior_weight) / (weight + self.prior_weight)
        return Score(agent_id, value, sum(1 for _, w in by_client.values() if w > 0), weight)
