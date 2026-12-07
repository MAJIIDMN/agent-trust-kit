"""Turn ERC-8004 feedback into one trust score per agent, five ways, each fixing the last one's hole.

- `naive`: the mean of every feedback, what `getSummary` over `getClients` returns. Anyone can
  rate, so a sybil swarm sets the score for free.
- `receipts`: only feedback backed by a verified x402 payment from the rater to the agent's wallet,
  one review per payment and one vote per rater, shrunk toward a neutral prior so a handful of
  reviews cannot dominate. Fake reviews now cost a purchase, but an attacker who owns the agent
  gets that money back (wash trading).
- `reviewers`: `receipts`, with each review weighted by the rater's credibility: verified money it
  paid to *other* agents, up to `credibility_usd`. Wash payments earn nothing, but credibility can
  be bought from honest sellers, and then the attack works again.
- `personal`: scores differ per viewer. The viewer's own paid experience counts most; other raters
  count by how well their ratings agreed with the viewer's on agents both bought from, and raters
  the viewer has no overlap with count through one hop of raters it trusts, else as strangers at
  their `reviewers` credibility, discounted. Old reviews decay with `half_life`. A sybil that
  smears an honest seller the viewer liked, or praises a cheater the viewer caught, loses its say
  with that viewer however much it paid.
- `validated`: `personal`, plus ERC-8004 validation responses from validators the viewer trusts,
  each a re-check of one sold answer. Reviews can be gamed; a trusted validator's re-check cannot,
  but the owner chooses what to submit, so it is evidence for honest sellers, not against cheaters.

All of them read only what the registries expose (feedback, its files, the payments they cite and
validation responses), so anyone can recompute them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from agenteconomy.receipts import PaymentLookup, ReceiptChecker, Verified
from agenteconomy.registry import Registry
from agenteconomy.validation import ValidationRegistry

Method = Literal["naive", "receipts", "reviewers", "personal", "validated"]
METHODS: tuple[Method, ...] = ("naive", "receipts", "reviewers", "personal", "validated")
PER_VIEWER: tuple[Method, ...] = ("personal", "validated")


@dataclass(frozen=True)
class Score:
    agent_id: int
    value: float  # 0-100
    reviews: int  # raters (and validations) that counted
    weight: float  # total weight behind `value`, prior excluded


# client -> agent -> (mean score of its paid reviews, recency weight of the newest)
Ratings = dict[str, dict[int, tuple[float, float]]]


@dataclass
class _State:
    verified: dict[int, list[Verified]]
    ratings: Ratings
    credibility: dict[tuple[str, int], float]
    agreement: dict[tuple[str, str], float]
    now: int


class TrustScorer:
    def __init__(
        self,
        registry: Registry,
        lookup: PaymentLookup,
        method: Method = "reviewers",
        prior_mean: float = 50.0,
        prior_weight: float = 3.0,
        credibility_usd: float = 0.003,
        half_life: float | None = None,
        own_weight: float = 3.0,
        stranger_weight: float = 0.5,
        hop_discount: float = 0.5,
        validation: ValidationRegistry | None = None,
        validators: list[str] | None = None,
        validation_weight: float = 5.0,
    ):
        """`half_life` is in blocks (rounds offline); None keeps every review at full weight."""
        self.registry = registry
        self.method = method
        self.prior_mean = prior_mean
        self.prior_weight = prior_weight
        self.credibility_usd = credibility_usd
        self.half_life = half_life
        self.own_weight = own_weight
        self.stranger_weight = stranger_weight
        self.hop_discount = hop_discount
        self.validation = validation
        self.validators = {v.lower() for v in validators or []}
        self.validation_weight = validation_weight
        self.checker = ReceiptChecker(lookup)
        self._cache: tuple[tuple[int, ...], int | None, _State] | None = None

    def scores(
        self, agent_ids: list[int], viewer: str | None = None, now: int | None = None
    ) -> dict[int, Score]:
        """`viewer` is the buyer asking; `personal` and `validated` without one score as a stranger."""
        if self.method == "naive":
            return {a: self._naive(a) for a in agent_ids}
        state = self._state(agent_ids, now)
        if self.method == "receipts":
            return {
                a: self._weighted(a, [(v, 1.0) for v in rows]) for a, rows in state.verified.items()
            }
        if self.method == "reviewers":
            return {
                a: self._weighted(a, [(v, state.credibility[(v.feedback.client, a)]) for v in rows])
                for a, rows in state.verified.items()
            }
        trust = self._rater_trust(viewer.lower(), state) if viewer else {}
        return {a: self._personal(a, viewer.lower() if viewer else None, trust, state)
                for a in agent_ids}  # fmt: skip

    # --- shared state, recomputed only when feedback changes ---

    def _state(self, agent_ids: list[int], now: int | None) -> _State:
        requested = now
        rows = {a: self.registry.feedback(a) for a in agent_ids}
        key = (*agent_ids, *(len(r) + 10**6 * sum(f.revoked for f in r) for r in rows.values()))
        if self._cache and self._cache[0] == key and self._cache[1] == requested:
            return self._cache[2]
        verified = {a: self._verified(a, rows[a]) for a in agent_ids}
        if now is None:
            blocks = [v.feedback.block for vs in verified.values() for v in vs]
            now = max(blocks, default=0)
        ratings = self._ratings(verified, now)
        state = _State(verified, ratings, self._credibility(verified), _agreement(ratings), now)
        self._cache = (key, requested, state)
        return state

    def _verified(self, agent_id: int, rows: list) -> list[Verified]:
        wallet = self.registry.agent_wallet(agent_id)
        out = []
        for f in rows:
            verdict = self.checker.check(f, wallet)
            if isinstance(verdict, Verified):
                out.append(verdict)
        return out

    def _decay(self, age: int) -> float:
        if not self.half_life:
            return 1.0
        return 0.5 ** (max(0, age) / self.half_life)

    def _ratings(self, verified: dict[int, list[Verified]], now: int) -> Ratings:
        sums: dict[str, dict[int, list[float]]] = {}
        for a, rows in verified.items():
            for v in rows:
                d = self._decay(now - v.feedback.block)
                acc = sums.setdefault(v.feedback.client, {}).setdefault(a, [0.0, 0.0, 0.0])
                acc[0] += _bounded(v.feedback.score) * d
                acc[1] += d
                acc[2] = max(acc[2], d)
        return {
            c: {a: (s / w if w else 0.0, newest) for a, (s, w, newest) in by_agent.items()}
            for c, by_agent in sums.items()
        }

    def _credibility(self, verified: dict[int, list[Verified]]) -> dict[tuple[str, int], float]:
        """(client, agent) -> 0..1: verified USD the client paid to agents with other owners."""
        owners = {a: self.registry.owner_of(a) for a in verified}
        spent: dict[str, dict[str, float]] = {}
        for a, rows in verified.items():
            for v in rows:
                by_owner = spent.setdefault(v.feedback.client, {})
                by_owner[owners[a]] = by_owner.get(owners[a], 0.0) + v.payment.usd
        return {
            (client, a): min(
                1.0,
                sum(usd for owner, usd in by_owner.items() if owner != owners[a])
                / self.credibility_usd,
            )
            for client, by_owner in spent.items()
            for a in verified
        }

    # --- scoring ---

    def _naive(self, agent_id: int) -> Score:
        rows = [f for f in self.registry.feedback(agent_id) if not f.revoked]
        if not rows:
            return Score(agent_id, self.prior_mean, 0, 0.0)
        return Score(agent_id, sum(f.score for f in rows) / len(rows), len(rows), float(len(rows)))

    def _weighted(self, agent_id: int, rows: list[tuple[Verified, float]]) -> Score:
        # One vote per rater: its paid-for reviews of this agent are averaged first, so a wallet
        # that buys and rates every round gains no more say than one that rated once.
        by_client: dict[str, tuple[list[float], float]] = {}
        for v, w in rows:
            scores, best = by_client.get(v.feedback.client, ([], 0.0))
            scores.append(_bounded(v.feedback.score))
            by_client[v.feedback.client] = (scores, max(w, best))
        weight = sum(w for _, w in by_client.values())
        total = sum(sum(s) / len(s) * w for s, w in by_client.values())
        value = (total + self.prior_mean * self.prior_weight) / (weight + self.prior_weight)
        return Score(agent_id, value, sum(1 for _, w in by_client.values() if w > 0), weight)

    def _rater_trust(self, viewer: str, state: _State) -> dict[str, float]:
        """Raters the viewer can judge: directly by agreement, else through one trusted rater."""
        direct = {
            r: state.agreement[(viewer, r)]
            for r in state.ratings
            if r != viewer and (viewer, r) in state.agreement
        }
        trust = dict(direct)
        for r in state.ratings:
            if r == viewer or r in direct:
                continue
            best = max(
                (tw * state.agreement.get((t, r), 0.0) for t, tw in direct.items() if tw > 0),
                default=0.0,
            )
            if best > 0:
                trust[r] = best * self.hop_discount
        return trust

    def _personal(
        self, agent_id: int, viewer: str | None, trust: dict[str, float], state: _State
    ) -> Score:
        num, den, counted = self.prior_mean * self.prior_weight, self.prior_weight, 0
        for client, by_agent in state.ratings.items():
            if agent_id not in by_agent:
                continue
            score, recency = by_agent[agent_id]
            if client == viewer:
                w = self.own_weight
            elif client in trust:
                w = trust[client]
            else:
                w = self.stranger_weight * state.credibility.get((client, agent_id), 0.0)
            w *= recency
            num, den, counted = num + w * score, den + w, counted + (w > 0)
        if self.method == "validated" and self.validation is not None:
            for v in self.validation.validations(agent_id):
                if v.response is None or v.validator not in self.validators:
                    continue
                w = self.validation_weight * self._decay(state.now - v.block)
                num, den, counted = num + w * v.response, den + w, counted + 1
        return Score(agent_id, num / den, counted, den - self.prior_weight)


def _bounded(score: float) -> float:
    """Feedback values are int128 on chain; a paid review moves a 0-100 score by 100 at most."""
    return min(100.0, max(0.0, score))


def _agreement(ratings: Ratings) -> dict[tuple[str, str], float]:
    """(a, b) -> 0..1 for raters that rated a common agent: 1 when they agree, 0 at half or worse.

    Agreement is 1 minus the mean absolute gap on common agents (scores are 0-100), stretched so
    that the agreement of a coin flip (0.5) counts as none.
    """
    raters = list(ratings)
    out: dict[tuple[str, str], float] = {}
    for i, a in enumerate(raters):
        ra = ratings[a]
        for b in raters[i + 1 :]:
            rb = ratings[b]
            common = ra.keys() & rb.keys()
            if not common:
                continue
            gap = sum(abs(ra[x][0] - rb[x][0]) for x in common) / len(common) / 100
            out[(a, b)] = out[(b, a)] = max(0.0, 1 - 2 * gap)
    return out
