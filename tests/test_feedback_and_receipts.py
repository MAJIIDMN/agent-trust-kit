import base64
import json

from agenteconomy import feedback
from agenteconomy.feedback import ProofOfPayment
from agenteconomy.receipts import ChainLookup, Ledger, verify
from agenteconomy.registry import MemoryRegistry

SELLER, BUYER, SYBIL = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x" + "cc" * 20
TX = "0x" + "11" * 32


def rate(r, client, value, tx, to=SELLER, agent=0):
    proof = (
        None
        if tx is None
        else ProofOfPayment(from_address=client, to_address=to, chain_id="84532", tx_hash=tx)
    )
    uri, digest = feedback.encode(feedback.build(agent, client, value, payment=proof))
    return r.give_feedback(client, agent, value, feedback_uri=uri, feedback_hash=digest)


def setup():
    r, ledger = MemoryRegistry(), Ledger()
    r.register(SELLER, "u")
    return r, ledger


def test_feedback_file_round_trips_and_hash_binds_it():
    file = feedback.build(
        4,
        BUYER,
        87,
        payment=ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX),
        tool="t",
    )
    uri, digest = feedback.encode(file)
    assert uri.startswith("data:application/json;base64,")
    back = feedback.decode(uri, digest)
    assert back is not None and back.proof_of_payment.tx_hash == TX
    raw = json.loads(base64.b64decode(uri.split(",", 1)[1]))
    assert raw["clientAddress"] == f"eip155:84532:{BUYER}" and raw["mcp"] == {"tool": "t"}
    assert feedback.decode(uri, b"\x00" * 32) is None
    assert feedback.decode("https://example.com/f.json") is None


def test_paid_review_counts_and_unpaid_ones_do_not():
    r, ledger = setup()
    ledger.record(TX, BUYER, SELLER, 0.001)
    rate(r, BUYER, 100, TX)
    rate(r, SYBIL, 100, "0x" + "22" * 32)  # invented transaction
    rate(r, SYBIL, 100, None)  # no proof at all
    v = verify(r.feedback(0), SELLER, ledger)
    assert [a.feedback.client for a in v.accepted] == [BUYER]
    reasons = sorted(reason for _, reason in v.rejected)
    assert reasons == [
        "no payment from this client to the agent's wallet in that transaction",
        "no proofOfPayment",
    ]


def test_someone_elses_payment_or_a_reused_one_does_not_count():
    r, ledger = setup()
    ledger.record(TX, BUYER, SELLER, 0.001)
    rate(r, SYBIL, 100, TX)  # cites the buyer's payment
    rate(r, BUYER, 100, TX)
    rate(r, BUYER, 100, TX)  # same payment, second review
    v = verify(r.feedback(0), SELLER, ledger)
    assert len(v.accepted) == 1 and v.accepted[0].feedback.client == BUYER
    assert "already backs another review" in " ".join(reason for _, reason in v.rejected)


def test_payment_to_another_wallet_does_not_count():
    r, ledger = setup()
    ledger.record(TX, BUYER, SYBIL, 0.001)
    rate(r, BUYER, 100, TX, to=SYBIL)
    assert verify(r.feedback(0), SELLER, ledger).accepted == []


def test_tampered_uri_is_rejected():
    r, ledger = setup()
    ledger.record(TX, BUYER, SELLER, 0.001)
    _uri, digest = feedback.encode(
        feedback.build(
            0,
            BUYER,
            0,
            payment=ProofOfPayment(
                from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX
            ),
        )
    )
    forged, _ = feedback.encode(
        feedback.build(
            0,
            BUYER,
            100,
            payment=ProofOfPayment(
                from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX
            ),
        )
    )
    r.give_feedback(BUYER, 0, 100, feedback_uri=forged, feedback_hash=digest)
    ((_row, reason),) = verify(r.feedback(0), SELLER, ledger).rejected
    assert "feedbackHash" in reason


class _Log:
    def __init__(self, address, topics, data):
        self.address, self.topics, self.data = address, topics, data


class _Receipt:
    def __init__(self, logs, status=1):
        self.logs, self.status = logs, status


class _Eth:
    def __init__(self, receipt):
        self.receipt = receipt

    def get_transaction_receipt(self, _tx):
        return self.receipt


class _W3:
    def __init__(self, receipt):
        self.eth = _Eth(receipt)


def _topic(address):
    return "0x" + "0" * 24 + address[2:]


def test_chain_lookup_reads_the_usdc_transfer_log():
    from agenteconomy import chain
    from agenteconomy.receipts import TRANSFER_TOPIC

    log = _Log(
        chain.USDC,
        [TRANSFER_TOPIC, _topic(BUYER), _topic(SELLER)],
        "0x" + hex(1000)[2:].rjust(64, "0"),
    )
    other = _Log("0x" + "99" * 20, [TRANSFER_TOPIC, _topic(BUYER), _topic(SELLER)], "0x" + "f" * 64)
    lookup = ChainLookup(_W3(_Receipt([other, log])))
    p = lookup.payment(TX, BUYER, SELLER)
    assert p is not None and p.usd == 0.001
    assert lookup.payment(TX, SYBIL, SELLER) is None
    assert ChainLookup(_W3(_Receipt([log], status=0))).payment(TX, BUYER, SELLER) is None
