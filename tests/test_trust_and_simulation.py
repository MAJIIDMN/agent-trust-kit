import pytest

from agenteconomy import feedback
from agenteconomy.feedback import ProofOfPayment
from agenteconomy.receipts import Ledger
from agenteconomy.registry import MemoryRegistry
from agenteconomy.simulation import MarketConfig, markdown, run, table
from agenteconomy.trust import TrustScorer

A, B, ATTACKER = "0x" + "a1" * 20, "0x" + "a2" * 20, "0x" + "ee" * 20
BUYER, SYBIL = "0x" + "bb" * 20, "0x" + "cc" * 20
n = 0


def paid_rate(r, ledger, client, agent, value, pay=True, to=None):
    global n
    n += 1
    tx = f"0x{n:064x}"
    if pay:
        ledger.record(tx, client, to or r.agent_wallet(agent), 0.001)
    proof = ProofOfPayment(
        from_address=client, to_address=r.agent_wallet(agent), chain_id="84532", tx_hash=tx
    )
    uri, digest = feedback.encode(feedback.build(agent, client, value, payment=proof))
    r.give_feedback(client, agent, value, feedback_uri=uri, feedback_hash=digest)


def market():
    r, ledger = MemoryRegistry(), Ledger()
    honest, other_honest, cheat = r.register(A, "h"), r.register(B, "h2"), r.register(ATTACKER, "c")
    return r, ledger, honest, other_honest, cheat


def test_unrated_agents_get_the_prior():
    r, ledger, *_ = market()
    assert TrustScorer(r, ledger, "receipts").scores([0])[0].value == 50.0
    assert TrustScorer(r, ledger, "naive").scores([0])[0].value == 50.0


def test_naive_counts_free_reviews_receipts_do_not():
    r, ledger, _honest, _, cheat = market()
    paid_rate(r, ledger, BUYER, cheat, 0)
    for _ in range(5):
        paid_rate(r, ledger, SYBIL, cheat, 100, pay=False)
    assert TrustScorer(r, ledger, "naive").scores([cheat])[cheat].value == pytest.approx(500 / 6)
    receipts = TrustScorer(r, ledger, "receipts").scores([cheat])[cheat]
    assert receipts.reviews == 1 and receipts.value == pytest.approx(150 / 4)


def test_one_vote_per_rater():
    r, ledger, honest, *_ = market()
    for _ in range(10):
        paid_rate(r, ledger, SYBIL, honest, 0)
    paid_rate(r, ledger, BUYER, honest, 100)
    s = TrustScorer(r, ledger, "receipts", prior_weight=0.0001).scores([honest])[honest]
    assert s.value == pytest.approx(50, abs=0.01)


def test_reviewers_ignore_wash_payments_but_count_spend_elsewhere():
    r, ledger, honest, other, cheat = market()
    paid_rate(r, ledger, SYBIL, cheat, 100)  # wash: money goes back to the attacker
    s = TrustScorer(r, ledger, "reviewers").scores([honest, other, cheat])
    assert s[cheat].weight == 0
    for agent in (honest, other, honest):
        paid_rate(r, ledger, BUYER, agent, 100)
    paid_rate(r, ledger, BUYER, cheat, 0)
    s = TrustScorer(r, ledger, "reviewers", credibility_usd=0.003).scores([honest, other, cheat])
    assert s[cheat].weight == 1.0  # the buyer paid $0.003 to other owners
    assert s[cheat].value < 50


def test_simulation_is_deterministic_and_shows_the_ladder():
    cfg = MarketConfig(buyers=8, sybils=12, rounds=15)
    assert run("naive", "fake", 1, cfg).final_scores == run("naive", "fake", 1, cfg).final_scores
    rows = {(r.attack, r.method): r for r in table(2, cfg)}
    assert rows["fake", "naive"].cheater_share > 0.5
    assert rows["fake", "receipts"].cheater_share < 0.2
    assert rows["wash", "naive"].cheater_share > 0.5
    assert rows["wash", "reviewers"].cheater_share < 0.2
    assert rows["bought", "reviewers"].attacker_cost_usd > 0
    assert "| bought | reviewers |" in markdown(list(rows.values()), cfg, 2)
