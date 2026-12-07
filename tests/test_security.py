"""Adversarial tests: everything on chain (feedback files, tags, URIs, validation files) is hostile."""

import base64
import importlib.util
import json
import math
import random
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from eth_account import Account
from eth_utils import keccak
from pydantic import SecretStr
from typer.testing import CliRunner
from web3.datastructures import AttributeDict

from agenteconomy import chain, export, feedback, validator
from agenteconomy.cli import Settings, app
from agenteconomy.feedback import DATA_URI, MAX_FILE_BYTES, ProofOfPayment, decode
from agenteconomy.indexer import IndexedRegistry, Indexer
from agenteconomy.receipts import TRANSFER_TOPIC, ChainLookup, Ledger, ReceiptChecker, verify
from agenteconomy.registry import ChainRegistry, MemoryRegistry, RegistryError
from agenteconomy.trust import TrustScorer
from agenteconomy.validation import (
    MemoryValidation,
    decode_file,
    encode_file,
    request_file,
    response_file,
)
from agenteconomy.validator import BadRequest, compare, fetch_expected, parse_arguments, recheck

SELLER, BUYER, SYBIL = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x" + "cc" * 20
OTHER, VALIDATOR = "0x" + "dd" * 20, "0x" + "f1" * 20
TX = "0x" + "12" * 32
ROOT = Path(__file__).parents[1]
SCORED = ("receipts", "reviewers", "personal", "validated")


# --- helpers ---


def rate(registry, client, agent, value, tx, *, decimals=0, file=None, digest=None):
    """Give feedback whose file cites `tx` as its proof of payment."""
    proof = ProofOfPayment(
        from_address=client, to_address=registry.agent_wallet(agent), chain_id="84532", tx_hash=tx
    )
    f = file or feedback.build(agent, client, value, payment=proof, tag1="accuracy")
    uri, h = feedback.encode(f)
    return registry.give_feedback(
        client, agent, value, decimals, tag1="accuracy", feedback_uri=uri,
        feedback_hash=digest or h,
    )  # fmt: skip


def topic(address):
    return "0x" + "0" * 24 + address.lower()[2:]


def transfer(frm, to, units, token=chain.USDC):
    return SimpleNamespace(
        address=token, topics=[TRANSFER_TOPIC, topic(frm), topic(to)], data=f"0x{units:064x}"
    )


class FakeEth:
    """Answers like web3: hashes with or without `0x`, short ones right-padded, others refused."""

    def __init__(self, receipts=None, error=None):
        self.receipts = receipts or {}
        self.error = error
        self.asked = []

    def get_transaction_receipt(self, tx):
        self.asked.append(tx)
        if self.error:
            raise self.error
        body = tx.lower().removeprefix("0x")
        int(body, 16)  # web3 refuses non-hex strings
        key = "0x" + body.ljust(64, "0")
        if key not in self.receipts:
            raise LookupError("TransactionNotFound")
        return self.receipts[key]


def chain_lookup(logs, status=1, tx=TX):
    eth = FakeEth({tx: SimpleNamespace(status=status, logs=logs)})
    return ChainLookup(SimpleNamespace(eth=eth)), eth


def market():
    """One seller agent (#0, wallet SELLER) on a fresh registry."""
    r = MemoryRegistry()
    r.register(SELLER, "seller")
    return r


# --- receipts: who paid whom, once ---


def test_tx_hash_without_0x_cannot_back_a_second_review():
    """Double spend: the same settlement cited as `0x…` and as bare hex."""
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 1000)])
    rate(r, BUYER, 0, 100, TX)
    rate(r, BUYER, 0, 100, TX.removeprefix("0x"))
    v = verify(r.feedback(0), SELLER, lookup)
    assert len(v.accepted) == 1


def test_truncated_tx_hash_cannot_back_a_second_review():
    """Double spend: web3 right-pads short hashes, so `…00` minus the zeros is the same tx."""
    tx = "0x" + "12" * 31 + "00"
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 1000)], tx=tx)
    rate(r, BUYER, 0, 100, tx)
    rate(r, BUYER, 0, 100, tx[:-2])
    v = verify(r.feedback(0), SELLER, lookup)
    assert len(v.accepted) == 1
    assert v.rejected[0][1] == "proofOfPayment txHash is not a transaction hash"


def test_uppercase_tx_hash_is_the_same_payment():
    """Double spend: case variants of one hash."""
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 1000)])
    rate(r, BUYER, 0, 100, TX)
    rate(r, BUYER, 0, 100, "0X" + TX[2:].upper())
    assert len(verify(r.feedback(0), SELLER, lookup).accepted) == 1


@pytest.mark.parametrize(
    "tx", [" " + TX, TX + "\n", TX + "00", "0x" + "zz" * 32, "", "0x", TX[:-1], f"{TX};drop"]
)
def test_malformed_tx_hash_is_rejected_without_a_lookup(tx):
    """Hash format tricks never reach the RPC."""
    r = market()
    lookup, eth = chain_lookup([transfer(BUYER, SELLER, 1000)])
    rate(r, BUYER, 0, 100, tx)
    v = verify(r.feedback(0), SELLER, lookup)
    assert v.accepted == [] and eth.asked == []


def test_one_payment_cannot_back_reviews_of_two_agents_sharing_a_wallet():
    """An owner's agents all start with the owner as wallet; one purchase rates only one of them."""
    r, ledger = MemoryRegistry(), Ledger()
    r.register(SELLER, "a")
    r.register(SELLER, "b")
    ledger.record(TX, BUYER, SELLER, 0.01)
    rate(r, BUYER, 0, 100, TX)
    rate(r, BUYER, 1, 100, TX)
    scores = TrustScorer(r, ledger, "receipts").scores([0, 1])
    assert sum(s.reviews for s in scores.values()) == 1


def test_same_client_same_tx_two_reviews_counts_once():
    """Replay: one purchase, many reviews."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    for _ in range(5):
        rate(r, BUYER, 0, 100, TX)
    v = verify(r.feedback(0), SELLER, ledger)
    assert len(v.accepted) == 1
    assert {reason for _, reason in v.rejected} == {"payment already backs another review"}


def test_sybil_cannot_cite_someone_elses_payment():
    """Proof theft: a sybil cites the buyer's real settlement."""
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 1000)])
    rate(r, SYBIL, 0, 100, TX)
    assert verify(r.feedback(0), SELLER, lookup).accepted == []


def test_payment_to_another_wallet_does_not_count():
    """Payee swap: the buyer paid someone, just not this agent's wallet."""
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, OTHER, 1000)])
    rate(r, BUYER, 0, 100, TX)
    assert verify(r.feedback(0), SELLER, lookup).accepted == []


def test_transfer_from_a_fake_token_is_ignored():
    """Token spoofing: a contract that emits a USDC-shaped Transfer event."""
    r = market()
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 10**12, token=OTHER)])
    rate(r, BUYER, 0, 100, TX)
    assert verify(r.feedback(0), SELLER, lookup).accepted == []


def test_reverted_transaction_does_not_count():
    """A reverted tx still has a receipt; its logs are void."""
    lookup, _ = chain_lookup([transfer(BUYER, SELLER, 1000)], status=0)
    assert lookup.payment(TX, BUYER, SELLER) is None


def test_rpc_failure_rejects_instead_of_raising():
    """A failing or hostile RPC makes a review not count; it never crashes scoring."""
    lookup = ChainLookup(SimpleNamespace(eth=FakeEth(error=TimeoutError("rpc down"))))
    r = market()
    rate(r, BUYER, 0, 100, TX)
    assert verify(r.feedback(0), SELLER, lookup).accepted == []


@pytest.mark.parametrize("data", ["0x", "0x" + "0" * 64, b""])
def test_zero_value_transfer_does_not_count(data):
    """A 0-unit transfer is not a payment."""
    log = transfer(BUYER, SELLER, 0)
    log.data = data
    lookup, _ = chain_lookup([log])
    assert lookup.payment(TX, BUYER, SELLER) is None


def test_erc721_shaped_transfer_is_ignored():
    """Four topics (an NFT Transfer with the token id indexed) is not a USDC payment."""
    log = transfer(BUYER, SELLER, 1000)
    log.topics = [*log.topics, "0x" + "00" * 31 + "05"]
    lookup, _ = chain_lookup([log])
    assert lookup.payment(TX, BUYER, SELLER) is None


def test_other_event_with_three_topics_is_ignored():
    """Approval(owner, spender, value) from USDC has the same shape but another topic."""
    log = transfer(BUYER, SELLER, 1000)
    log.topics = ["0x" + keccak(text="Approval(address,address,uint256)").hex(), *log.topics[1:]]
    lookup, _ = chain_lookup([log])
    assert lookup.payment(TX, BUYER, SELLER) is None


def test_bytes_topics_and_checksummed_addresses_match():
    """Format tricks: bytes topics, uppercase topic hex and checksummed payer all normalize."""
    payer = Account.from_key(b"\x01" * 32).address
    log = SimpleNamespace(
        address=chain.USDC.upper().replace("0X", "0x"),
        topics=[bytes.fromhex(TRANSFER_TOPIC[2:]), topic(payer).upper(), bytes.fromhex(topic(SELLER)[2:])],
        data=(2500).to_bytes(32, "big"),
    )  # fmt: skip
    lookup, _ = chain_lookup([log])
    p = lookup.payment(TX, payer, SELLER)
    assert p is not None and p.usd == 0.0025 and p.payer == payer.lower()


def test_only_transfers_between_the_two_parties_are_summed():
    """A tx that pays several parties credits only what went from client to agent."""
    logs = [transfer(BUYER, SELLER, 1000), transfer(BUYER, OTHER, 10**9),
            transfer(OTHER, SELLER, 10**9), transfer(BUYER, SELLER, 500)]  # fmt: skip
    lookup, _ = chain_lookup(logs)
    assert lookup.payment(TX, BUYER, SELLER).usd == 0.0015


def test_payment_below_minimum_is_rejected():
    """Dust payments do not count when a minimum is set."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.0001)
    rate(r, BUYER, 0, 100, TX)
    ((_, reason),) = verify(r.feedback(0), SELLER, ledger, min_usd=0.001).rejected
    assert reason.startswith("payment $")


def test_feedback_hash_mismatch_is_rejected():
    """The file in the URI is not the one the hash commits to."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    rate(r, BUYER, 0, 100, TX, digest=b"\x01" * 32)
    assert verify(r.feedback(0), SELLER, ledger).accepted == []


def test_file_for_another_agent_is_rejected():
    """A file written for agent 1 replayed on agent 0."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    file = feedback.build(1, BUYER, 100, payment=proof)
    rate(r, BUYER, 0, 100, TX, file=file)
    assert verify(r.feedback(0), SELLER, ledger).accepted == []


@pytest.mark.parametrize(
    "client_address",
    [f"eip155:1:{BUYER}", f"x{BUYER}", f"eip155:84532:{SYBIL}{BUYER[2:]}", BUYER, ""],
)
def test_file_naming_another_client_or_chain_is_rejected(client_address):
    """Client confusion: a suffix match would accept junk prefixes and other chains."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    file = feedback.build(0, BUYER, 100, payment=proof).model_copy(
        update={"client_address": client_address}
    )
    rate(r, BUYER, 0, 100, TX, file=file)
    ((_, reason),) = verify(r.feedback(0), SELLER, ledger).rejected
    assert reason == "file names another agent or client"


def test_checksummed_client_in_file_is_accepted():
    """Case is not identity: a checksummed client address in the file still matches."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    file = feedback.build(0, BUYER.upper().replace("0X", "0x"), 100, payment=proof)
    rate(r, BUYER, 0, 100, TX, file=file)
    assert len(verify(r.feedback(0), SELLER, ledger).accepted) == 1


def test_revocation_after_verification_is_honoured():
    """Cache staleness: a verdict cached as paid must flip once the feedback is revoked."""
    r, ledger = market(), Ledger()
    ledger.record(TX, BUYER, SELLER, 0.01)
    f = rate(r, BUYER, 0, 100, TX)
    checker = ReceiptChecker(ledger)
    assert not isinstance(checker.check(f, SELLER), str)
    assert checker.check(replace(f, revoked=True), SELLER) == "revoked"


def test_missing_proof_of_payment_is_rejected():
    """A well-formed file with no proof does not count."""
    r, ledger = market(), Ledger()
    rate(r, BUYER, 0, 100, TX, file=feedback.build(0, BUYER, 100, payment=None))
    ((_, reason),) = verify(r.feedback(0), SELLER, ledger).rejected
    assert reason == "no proofOfPayment"


# --- feedback file decoding ---


def uri_of(raw: bytes) -> str:
    return DATA_URI + base64.b64encode(raw).decode()


def good_file() -> dict:
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    return feedback.build(0, BUYER, 100, payment=proof).model_dump(by_alias=True, exclude_none=True)


@pytest.mark.parametrize(
    "raw",
    [b"[1,2]", b'"str"', b"1", b"null", b"true", b"{}", b"", b"{", b"\x00\x01"],
    ids=["list", "string", "number", "null", "bool", "empty-object", "empty", "truncated", "nul"],
)
def test_non_object_or_incomplete_json_is_refused(raw):
    """Non-object JSON and missing fields decode to None, never raise."""
    assert decode(uri_of(raw)) is None


def test_deeply_nested_json_is_refused():
    """Recursion bomb inside the size limit."""
    raw = b'{"a":' * 2500 + b"1" + b"}" * 2500
    assert len(raw) < MAX_FILE_BYTES and decode(uri_of(raw)) is None
    assert decode(uri_of(b"[" * 16000)) is None


def test_oversized_uri_and_payload_are_refused_before_parsing():
    """Size limits: long URI, and decoded bytes over the cap with a URI under it."""
    assert decode(DATA_URI + "A" * (MAX_FILE_BYTES * 2 + 1)) is None
    body = {**good_file(), "pad": "x" * (MAX_FILE_BYTES + 10)}
    uri = uri_of(json.dumps(body).encode())
    assert len(uri) <= MAX_FILE_BYTES * 2 and decode(uri) is None


def test_invalid_utf8_is_refused():
    """Bytes that are not text."""
    assert decode(uri_of(b'{"agentId": "\xff\xfe\xfa"}')) is None


@pytest.mark.parametrize("value", ["NaN", "Infinity", "-Infinity", "1e999", "1.5", '"100"x'])
def test_non_integer_value_is_refused(value):
    """NaN, infinities and floats are not an int value."""
    raw = json.dumps(good_file()).replace('"value": 100', f'"value": {value}').encode()
    assert decode(uri_of(raw)) is None


def test_huge_integer_is_refused_without_crashing():
    """Python's int-digit limit turns a 5000-digit value into a refusal, not a crash."""
    raw = json.dumps(good_file()).replace('"value": 100', '"value": ' + "9" * 5000).encode()
    assert decode(uri_of(raw)) is None


@pytest.mark.parametrize(
    "mangle",
    [
        lambda u: u.replace(";base64,", ","),
        lambda u: u.replace("data:", "DATA:"),
        lambda u: u.replace("application/json", "text/plain"),
        lambda u: u + "\n",
        lambda u: u[:40] + " " + u[40:],
        lambda u: u + "-_",
        lambda u: u.rstrip("=") + "A",
        lambda u: "https://evil.example/f.json#" + u,
    ],
    ids=["no-base64", "uppercase", "media-type", "newline", "space", "urlsafe", "padding", "url"],
)
def test_uri_variants_are_refused(mangle):
    """Only a strict base64 JSON data: URI is accepted."""
    uri, _ = feedback.encode(feedback.FeedbackFile.model_validate(good_file()))
    assert decode(uri) is not None
    assert decode(mangle(uri)) is None


def test_hash_commits_to_exact_bytes():
    """Re-serialized JSON with the same meaning does not match the original hash."""
    file = feedback.FeedbackFile.model_validate(good_file())
    uri, digest = feedback.encode(file)
    spaced = json.dumps(file.model_dump(by_alias=True, exclude_none=True), indent=2).encode()
    assert decode(uri, digest) is not None
    assert decode(uri_of(spaced), digest) is None


def test_unicode_tags_round_trip():
    """Bidi overrides, emoji and NULs survive encoding unchanged and are only data."""
    tag = "‮evil‬ 日本 🙂 \x00 <script>"
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    file = feedback.build(0, BUYER, 100, payment=proof, tag1=tag, endpoint=tag)
    back = decode(*feedback.encode(file))
    assert back is not None and back.tag1 == tag and back.endpoint == tag


def test_random_payloads_never_raise():
    """Property loop: arbitrary bytes and arbitrary base64 strings decode or return None."""
    rng = random.Random(8004)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    for _ in range(400):
        raw = rng.randbytes(rng.randrange(0, 400))
        assert decode(uri_of(raw)) is None
        junk = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 200)))
        assert decode(DATA_URI + junk) is None
        assert decode_file(DATA_URI + junk) in (None, {}) or isinstance(
            decode_file(DATA_URI + junk), dict
        )


# --- trust scoring ---


def scored_market(value, decimals=0):
    """Agent 0 has one paid review with this value; agent 1 (other owner) one honest review."""
    r, ledger = MemoryRegistry(), Ledger()
    r.register(SELLER, "a")
    r.register(OTHER, "b")
    for n, (agent, v, d) in enumerate([(0, value, decimals), (1, 100, 0)]):
        tx = f"0x{n + 1:064x}"
        ledger.record(tx, BUYER, r.agent_wallet(agent), 0.01)
        rate(r, BUYER, agent, v, tx, decimals=d)
    return r, ledger


@pytest.mark.parametrize("method", SCORED)
@pytest.mark.parametrize("value", [10**38, -(10**38)])
def test_one_paid_review_cannot_leave_the_0_100_range(method, value):
    """Score overflow: an int128 value of 1e38 must not dominate the score."""
    r, ledger = scored_market(value)
    s = TrustScorer(r, ledger, method).scores([0, 1], viewer=BUYER)[0]
    assert 0.0 <= s.value <= 100.0


@pytest.mark.parametrize("method", SCORED)
def test_extreme_value_counts_like_the_bound(method):
    """A review of 1e38 moves the score exactly as far as a review of 100."""
    big = TrustScorer(*scored_market(10**38), method).scores([0, 1], viewer=BUYER)[0]
    top = TrustScorer(*scored_market(100), method).scores([0, 1], viewer=BUYER)[0]
    low = TrustScorer(*scored_market(-(10**38)), method).scores([0, 1], viewer=BUYER)[0]
    zero = TrustScorer(*scored_market(0), method).scores([0, 1], viewer=BUYER)[0]
    assert math.isclose(big.value, top.value) and math.isclose(low.value, zero.value)


def test_value_decimals_scale_the_score():
    """5000 at 2 decimals is 50, the same as 50 at 0."""
    a = TrustScorer(*scored_market(5000, 2), "receipts").scores([0, 1])[0]
    b = TrustScorer(*scored_market(50), "receipts").scores([0, 1])[0]
    assert math.isclose(a.value, b.value)


def test_random_markets_always_score_finite_and_in_range():
    """Property loop: extreme values and decimals never yield NaN, inf or out-of-range scores."""
    rng = random.Random(42)
    for _ in range(25):
        r, ledger = MemoryRegistry(), Ledger()
        owners = ["0x" + rng.randbytes(20).hex() for _ in range(3)]
        for o in owners:
            r.register(o, "x")
        clients = ["0x" + rng.randbytes(20).hex() for _ in range(4)]
        for n in range(12):
            agent, client = rng.randrange(3), rng.choice(clients)
            value = rng.choice([0, 100, 10**38, -(10**38), rng.randint(-(10**38), 10**38)])
            tx = "0x" + rng.randbytes(32).hex()
            if rng.random() < 0.8:
                ledger.record(tx, client, r.agent_wallet(agent), rng.choice([1e-6, 0.001, 5.0]))
            r.clock = n
            rate(r, client, agent, value, tx, decimals=rng.randrange(0, 19))
        for method in SCORED:
            scorer = TrustScorer(r, ledger, method, half_life=rng.choice([None, 1.0, 8.0]))
            for viewer in (None, clients[0]):
                for s in scorer.scores([0, 1, 2], viewer=viewer).values():
                    assert math.isfinite(s.value) and 0.0 <= s.value <= 100.0, (method, s)
                    assert math.isfinite(s.weight) and s.weight >= 0


def test_revoking_paid_feedback_drops_it_from_a_cached_scorer():
    """Cache staleness: the scorer must notice revocations between calls."""
    r, ledger = scored_market(100)
    scorer = TrustScorer(r, ledger, "receipts")
    assert scorer.scores([0, 1])[0].value > 50
    given = r._feedback[0][BUYER]
    given[0] = replace(given[0], revoked=True)
    assert scorer.scores([0, 1])[0].value == 50.0


def test_validations_count_only_from_trusted_validators_case_insensitively():
    """Validator spoofing: the owner's own validator approving everything adds nothing."""
    r, ledger = scored_market(100)
    v = MemoryValidation(r)
    for n, who in enumerate([OTHER.replace("dd", "ee"), VALIDATOR]):
        h = bytes([n + 1]) * 32
        v.request(SELLER, who, 0, "data:", h)
        v.respond(who, h, 100 if n == 0 else 0)
    trusted = [VALIDATOR.upper().replace("0X", "0x")]
    s = TrustScorer(r, ledger, "validated", validation=v, validators=trusted)
    base = TrustScorer(r, ledger, "personal").scores([0, 1], viewer=BUYER)[0]
    assert s.scores([0, 1], viewer=BUYER)[0].value < base.value  # only the trusted 0 counted


# --- validation registry rules (vs ValidationRegistryUpgradeable.sol) ---


def validation_market():
    r = MemoryRegistry()
    r.register(SELLER, "a")
    return r, MemoryValidation(r)


def test_only_owner_can_request_and_owner_case_does_not_matter():
    """`Not authorized` for anyone but the owner; checksummed owner is still the owner."""
    _, v = validation_market()
    with pytest.raises(RegistryError, match="Not authorized"):
        v.request(SYBIL, VALIDATOR, 0, "", b"\x01" * 32)
    v.request(SELLER.upper().replace("0X", "0x"), VALIDATOR, 0, "", b"\x01" * 32)


@pytest.mark.parametrize("zero", ["0x" + "00" * 20, "0X" + "00" * 20])
def test_zero_validator_is_refused_in_any_case(zero):
    """`bad validator`, also for an uppercase 0X prefix."""
    _, v = validation_market()
    with pytest.raises(RegistryError, match="bad validator"):
        v.request(SELLER, zero, 0, "", b"\x01" * 32)


def test_request_hash_is_global_and_single_use():
    """`exists`: a request hash cannot be reused, not even for another agent."""
    r, v = validation_market()
    r.register(OTHER, "b")
    v.request(SELLER, VALIDATOR, 0, "", b"\x01" * 32)
    with pytest.raises(RegistryError, match="exists"):
        v.request(OTHER, VALIDATOR, 1, "", b"\x01" * 32)


def test_request_for_unknown_agent_reverts():
    """ownerOf reverts for a token that does not exist."""
    _, v = validation_market()
    with pytest.raises(RegistryError, match="ERC721NonexistentToken"):
        v.request(SELLER, VALIDATOR, 99, "", b"\x01" * 32)


@pytest.mark.parametrize(
    ("sender", "response", "message"),
    [(SYBIL, 50, "not validator"), (SELLER, 50, "not validator"), (VALIDATOR, 101, "resp>100"),
     (VALIDATOR, -1, "resp>100"), (VALIDATOR, 10**9, "resp>100")],
)  # fmt: skip
def test_respond_rules(sender, response, message):
    """Only the named validator responds, and only 0-100."""
    _, v = validation_market()
    v.request(SELLER, VALIDATOR, 0, "", b"\x01" * 32)
    with pytest.raises(RegistryError, match=message):
        v.respond(sender, b"\x01" * 32, response)


def test_respond_to_unknown_request_reverts():
    """`unknown` request hash."""
    _, v = validation_market()
    with pytest.raises(RegistryError, match="unknown"):
        v.respond(VALIDATOR, b"\x09" * 32, 100)


def test_latest_response_wins_and_counts_once():
    """Re-responding overwrites, as in the contract; summary counts the request once."""
    _, v = validation_market()
    v.request(SELLER, VALIDATOR, 0, "", b"\x01" * 32)
    v.request(SELLER, VALIDATOR, 0, "", b"\x02" * 32)  # never answered: not counted
    v.respond(VALIDATOR.upper().replace("0X", "0x"), b"\x01" * 32, 100)
    v.respond(VALIDATOR, b"\x01" * 32, 20)
    assert v.summary(0) == (1, 20)
    assert v.summary(0, [SYBIL]) == (0, 0)


@pytest.mark.parametrize("raw", [b"[1]", b'"x"', b"null", b"[" * 8000 + b"]" * 8000, b"\xff"])
def test_validation_files_refuse_non_objects(raw):
    """Request/response files must be JSON objects."""
    assert decode_file(uri_of(raw)) is None


def test_deeply_nested_validation_file_does_not_crash_decode_or_export():
    """Nesting bomb inside the size limit: decoded or refused, and still printable as text."""
    raw = b'{"tool":' + b'{"a":' * 3000 + b"1" + b"}" * 3001
    body = decode_file(uri_of(raw))
    assert body is None or len(export._text(body.get("tool"), 60)) <= 60


def test_validation_file_hash_and_size():
    """Tampered or oversized validation files are refused."""
    uri, h = encode_file({"note": "ok"})
    assert decode_file(uri, h) == {"note": "ok"}
    assert decode_file(uri, keccak(b"other")) is None
    assert decode_file(DATA_URI + "A" * (2 * 16_384 + 4)) is None


# --- validator: only api.worldbank.org, strict arguments ---


GOOD_ARGS = {"indicator_id": "SP.POP.TOTL", "countries": ["IDN", "BRA"], "most_recent": 3}


@pytest.mark.parametrize(
    "change",
    [
        {"indicator_id": ".."},
        {"indicator_id": "."},
        {"indicator_id": ".hidden"},
        {"indicator_id": "_x"},
        {"indicator_id": "SP.POP.TOTL/../x"},
        {"indicator_id": "SP.POP.TOTL?format=xml"},
        {"indicator_id": "SP.POP.TOTL#frag"},
        {"indicator_id": "SP%2FPOP"},
        {"indicator_id": "SP POP"},
        {"indicator_id": "SP.POP.TOTL\r\nHost: evil"},
        {"indicator_id": "\uff33\uff30.POP"},
        {"indicator_id": "A" * 65},
        {"indicator_id": ""},
        {"indicator_id": None},
        {"indicator_id": ["SP.POP.TOTL"]},
        {"countries": ["IDN\n"]},
        {"countries": ["ID"]},
        {"countries": ["IDNN"]},
        {"countries": ["\uff29\uff24\uff2e"]},
        {"countries": "IDN"},
        {"countries": [None]},
        {"countries": [["IDN"]]},
        {"countries": {"IDN": 1}},
        {"most_recent": 0},
        {"most_recent": -1},
        {"most_recent": 5.0},
        {"most_recent": "5"},
        {"most_recent": None},
        {"most_recent": False},
    ],
)
def test_validator_refuses_injection_attempts(change):
    """Path traversal, query/fragment/CRLF injection, unicode lookalikes, wrong types."""
    with pytest.raises(BadRequest):
        parse_arguments({**GOOD_ARGS, **change})


def test_validator_accepts_real_arguments():
    """The happy path still parses."""
    assert parse_arguments(GOOD_ARGS) == ("SP.POP.TOTL", ["IDN", "BRA"], 3)
    assert parse_arguments({**GOOD_ARGS, "indicator_id": "NY.GDP.MKTP.CD"})[0] == "NY.GDP.MKTP.CD"


def own_client(monkeypatch, handler):
    """Make the validator's own httpx.Client use a mock transport, keeping its settings."""
    real, made = httpx.Client, []

    def factory(**kw):
        made.append(kw)
        return real(transport=httpx.MockTransport(handler), **kw)

    monkeypatch.setattr(validator.httpx, "Client", factory)
    return made


def test_validator_does_not_follow_redirects(monkeypatch):
    """Open redirect: api.worldbank.org answering 302 to another host is an error, not a fetch."""
    seen = []

    def handler(request):
        seen.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://evil.example/steal"})

    made = own_client(monkeypatch, handler)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_expected(GOOD_ARGS)
    assert seen == ["api.worldbank.org"] and made[0]["follow_redirects"] is False


def test_validator_builds_a_fixed_url(monkeypatch):
    """Only the documented path and parameters are sent."""
    seen = []

    def handler(request):
        seen.append(request.url)
        return httpx.Response(200, json=[{}, []])

    own_client(monkeypatch, handler)
    assert fetch_expected(GOOD_ARGS) == []
    (url,) = seen
    assert url.scheme == "https" and url.host == "api.worldbank.org"
    assert url.path == "/v2/country/IDN;BRA/indicator/SP.POP.TOTL"
    assert dict(url.params) == {"format": "json", "mrv": "3", "per_page": "1000"}


def test_validator_fails_closed_on_malformed_json(monkeypatch):
    """A broken source response raises instead of producing a score."""
    own_client(monkeypatch, lambda request: httpx.Response(200, text="<html>oops"))
    with pytest.raises(ValueError):
        recheck(GOOD_ARGS, [])


@pytest.mark.parametrize("body", [{"message": "x"}, [], [{}], [{}, None], "str", 5])
def test_validator_scores_zero_on_unexpected_payload(monkeypatch, body):
    """Error objects and odd shapes from the source yield 0, never a pass."""
    own_client(monkeypatch, lambda request: httpx.Response(200, json=body))
    assert recheck(GOOD_ARGS, [{"country_iso3": "IDN", "year": 2024, "value": 1}])[0] == 0


TRUTH = [{"country_iso3": "IDN", "year": y, "value": float(y)} for y in range(2020, 2025)]


def test_duplicate_sold_rows_cannot_inflate_the_match():
    """Selling one correct row five times is not five correct rows."""
    one = TRUTH[-1]
    assert compare([one] * 5, TRUTH)[0] == 20
    assert compare([one] * 50, TRUTH)[0] <= 20


def test_huge_sold_number_does_not_crash_the_validator():
    """float(10**400) overflows; that is a mismatch, not a crash."""
    sold = [{**TRUTH[0], "value": 10**400}, *TRUTH[1:]]
    assert compare(sold, TRUTH)[0] == 80


@pytest.mark.parametrize("value", [True, False, float("nan"), float("inf"), "2020", [2020], None])
def test_non_numeric_sold_values_do_not_match(value):
    """Type confusion: bools, NaN, inf, strings and lists never equal a number."""
    sold = [{"country_iso3": "IDN", "year": 2020, "value": value}]
    truth = [{"country_iso3": "IDN", "year": 2020, "value": 1.0 if value is True else 2020.0}]
    assert compare(sold, truth)[0] == 0


def test_garbage_sold_rows_are_skipped():
    """Non-dict rows and rows with broken keys are ignored."""
    sold = ["x", 5, None, [1], {"country_iso3": "IDN"}, {"country_iso3": "IDN", "year": "abc"}]
    assert compare(sold, TRUTH)[0] == 0


# --- indexer ---


def fb_event(agent, client, index, value, block, tag="accuracy", uri="data:x"):
    return AttributeDict(
        {
            "args": AttributeDict(
                {"agentId": agent, "clientAddress": client, "feedbackIndex": index, "value": value,
                 "valueDecimals": 0, "tag1": tag, "tag2": tag, "endpoint": tag, "feedbackURI": uri,
                 "feedbackHash": b"\x01" * 32}
            ),
            "blockNumber": block,
            "transactionHash": bytes([index % 256]) * 32,
            "logIndex": 0,
        }
    )  # fmt: skip


def revoke_event(agent, client, index, block):
    return AttributeDict(
        {
            "args": AttributeDict({"agentId": agent, "clientAddress": client, "feedbackIndex": index}),
            "blockNumber": block,
        }
    )  # fmt: skip


class FilteringChain:
    """A fake ChainRegistry whose log queries honour the agentId filter, like an RPC."""

    def __init__(self, events):
        self.events = events
        names = ("NewFeedback", "FeedbackRevoked")
        self.reputation = SimpleNamespace(events=SimpleNamespace(**{n: n for n in names}))
        self.w3 = SimpleNamespace(eth=SimpleNamespace(block_number=1000))

    def _logs(self, event, filters, start, head):
        return [
            e for e in self.events.get(event, [])
            if e.args.agentId == filters["agentId"] and start <= e.blockNumber <= head
        ]  # fmt: skip


def test_revocation_of_one_agent_does_not_leak_to_another(tmp_path):
    """Data confusion: same (client, index) on two agents; only the revoked one is revoked."""
    chain_ = FilteringChain(
        {"NewFeedback": [fb_event(7, BUYER, 1, 90, 10), fb_event(8, BUYER, 1, 10, 11)],
         "FeedbackRevoked": [revoke_event(8, BUYER, 1, 12)]}
    )  # fmt: skip
    idx = Indexer(chain_, tmp_path / "i.sqlite", start_block=0, confirmations=0)
    idx.sync([7, 8])
    reg = IndexedRegistry(idx)
    assert [f.revoked for f in reg.feedback(7)] == [False]
    assert [f.revoked for f in reg.feedback(8)] == [True]


def test_sql_metacharacters_in_chain_strings_are_stored_verbatim(tmp_path):
    """SQL injection through tags, endpoint and URI is just text."""
    evil = "x'); DROP TABLE feedback; --"
    chain_ = FilteringChain(
        {"NewFeedback": [fb_event(7, BUYER, 1, 90, 10, tag=evil, uri=evil),
                         fb_event(7, SYBIL, 1, 5, 11)]}
    )  # fmt: skip
    idx = Indexer(chain_, tmp_path / "i.sqlite", start_block=0, confirmations=0)
    idx.sync([7])
    rows = IndexedRegistry(idx).feedback(7)
    assert len(rows) == 2
    assert (rows[0].tag1, rows[0].tag2, rows[0].endpoint, rows[0].feedback_uri) == (evil,) * 4


def test_int128_extremes_round_trip_through_sqlite(tmp_path):
    """Values beyond SQLite's int64 keep their exact value."""
    lo, hi = -(2**127), 2**127 - 1
    chain_ = FilteringChain(
        {"NewFeedback": [fb_event(7, BUYER, 1, lo, 10), fb_event(7, BUYER, 2, hi, 11)]}
    )
    idx = Indexer(chain_, tmp_path / "i.sqlite", start_block=0, confirmations=0)
    idx.sync([7])
    assert [f.value for f in IndexedRegistry(idx).feedback(7)] == [lo, hi]


# --- export ---


def test_export_truncates_chain_strings_and_stays_valid_json(monkeypatch):
    """Oversized or hostile names, tags, tools and notes are cut; scores stay in range."""
    payload = "<img src=x onerror=alert(1)>" * 50
    r = MemoryRegistry()
    r.register(SELLER, feedback.registration_file(payload, payload, mcp_endpoint=None))
    proof = ProofOfPayment(from_address=BUYER, to_address=SELLER, chain_id="84532", tx_hash=TX)
    file = feedback.build(0, BUYER, 10**38, payment=proof, tag1=payload)
    uri, h = feedback.encode(file)
    r.give_feedback(BUYER, 0, 10**38, 0, payload, payload, payload, uri, h)
    v = MemoryValidation(r)
    req_uri, req_hash = request_file(0, payload, {}, [], payload)
    v.request(SELLER, VALIDATOR, 0, req_uri, req_hash)
    resp_uri, resp_hash = response_file(req_hash, 100, [], payload)
    v.respond(VALIDATOR, req_hash, 100, resp_uri, resp_hash, tag=payload)

    eth = FakeEth({TX: SimpleNamespace(status=1, logs=[transfer(BUYER, SELLER, 1000)])})
    indexer = SimpleNamespace(
        registry=SimpleNamespace(w3=SimpleNamespace(eth=eth)),
        transactions=lambda aid: {},
        synced_block=lambda aid: 1,
    )
    monkeypatch.setattr(export.simulation, "table", lambda seeds, cfg: [])
    monkeypatch.setattr(export.simulation, "markdown", lambda rows, cfg, seeds: "summary\n")
    data = export.snapshot(r, v, indexer, [0], BUYER, [VALIDATOR], 1)
    json.dumps(data, allow_nan=False)
    (agent,) = data["agents"]
    assert len(agent["name"]) <= 80 and len(agent["description"]) <= 200
    (review,) = agent["reviews"]
    assert review["counted"] and len(review["tag"]) <= 40
    (check,) = agent["validations"]
    assert len(check["tag"]) <= 40 and len(check["tool"]) <= 60
    assert len(check["note"]) <= 200 and len(check["paymentTx"]) <= 66
    assert all(0 <= agent["scores"][m] <= 100 for m in SCORED)


# --- secrets: CLI, settings, chain guards, deploy script ---


DUMMY_KEY = "0x" + keccak(text="agent-economy security test, never funded").hex()


def no_key_in(text: str) -> bool:
    return DUMMY_KEY[2:] not in text.lower()


def test_settings_never_render_keys(monkeypatch, tmp_path):
    """SecretStr keeps keys out of repr, str and JSON dumps."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SELLER_KEY", DUMMY_KEY)
    monkeypatch.setenv("BUYER_KEY", DUMMY_KEY)
    s = Settings()
    assert s.seller_key.get_secret_value() == DUMMY_KEY
    for text in (repr(s), str(s), s.model_dump_json(), repr(s.model_dump())):
        assert no_key_in(text)


def test_balances_prints_addresses_never_keys(monkeypatch, tmp_path):
    """`balances` shows the derived address; the key itself never reaches the output."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SELLER_KEY", DUMMY_KEY)
    monkeypatch.delenv("BUYER_KEY", raising=False)

    class FakeWeb3:
        HTTPProvider = staticmethod(lambda url: url)

        def __init__(self, provider):
            call = SimpleNamespace(call=lambda: 0)
            contract = SimpleNamespace(functions=SimpleNamespace(balanceOf=lambda a: call))
            self.eth = SimpleNamespace(get_balance=lambda a: 0, contract=lambda *a, **k: contract)

    monkeypatch.setattr("web3.Web3", FakeWeb3)
    result = CliRunner().invoke(app, ["balances"])
    assert result.exit_code == 0, result.output
    assert Account.from_key(DUMMY_KEY).address in result.output
    assert "buyer: not set" in result.output and no_key_in(result.output)


def test_live_demo_error_does_not_echo_a_key(monkeypatch, tmp_path):
    """With only one key set, the error names the variables, not their values."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SELLER_KEY", DUMMY_KEY)
    monkeypatch.delenv("BUYER_KEY", raising=False)
    result = CliRunner().invoke(app, ["demo", "--live"])
    assert result.exit_code != 0 and no_key_in(result.output)


class Spy:
    def __init__(self):
        self.calls = []

    def __call__(self, *args, **kwargs):
        self.calls.append(args)
        raise RuntimeError("stop here")


def chain_registry(chain_id):
    eth = SimpleNamespace(
        chain_id=chain_id,
        contract=lambda *a, **k: SimpleNamespace(),
        get_transaction_count=lambda *a: 0,
    )
    account = SimpleNamespace(address=BUYER, sign_transaction=Spy())
    return ChainRegistry(SimpleNamespace(eth=eth), account), account


@pytest.mark.parametrize("chain_id", [1, 8453, 11155111, 31337])
def test_chain_registry_refuses_to_sign_off_base_sepolia(chain_id):
    """A mainnet or wrong RPC_URL must not get a signed transaction."""
    reg, account = chain_registry(chain_id)
    fn = SimpleNamespace(build_transaction=Spy())
    with pytest.raises(RegistryError, match="Base Sepolia"):
        reg._send(fn)
    assert fn.build_transaction.calls == [] and account.sign_transaction.calls == []


def test_chain_registry_signs_on_base_sepolia_with_the_right_chain_id():
    """On Base Sepolia the transaction is built for chain 84532."""
    reg, _ = chain_registry(chain.CHAIN_ID)
    fn = SimpleNamespace(build_transaction=Spy())
    with pytest.raises(RuntimeError, match="stop here"):
        reg._send(fn)
    assert fn.build_transaction.calls[0][0]["chainId"] == chain.CHAIN_ID


def test_chain_registry_refuses_to_act_for_another_address():
    """The client/owner argument must be the signing account; no RPC is touched otherwise."""
    reg, _ = chain_registry(chain.CHAIN_ID)
    with pytest.raises(RegistryError):
        reg.give_feedback(SYBIL, 0, 100)
    with pytest.raises(RegistryError):
        reg.register(SYBIL, "data:")


def load_deploy_script():
    spec = importlib.util.spec_from_file_location("deploy_validation", ROOT / "scripts" / "deploy_validation.py")  # fmt: skip
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("chain_id", [1, 8453, 11155111])
def test_deploy_script_refuses_other_chains_before_using_the_key(monkeypatch, capsys, chain_id):
    """Wrong chain: exit before the key is turned into an account or anything is sent."""
    mod = load_deploy_script()
    from_key = Spy()

    class FakeWeb3:
        HTTPProvider = staticmethod(lambda url: url)

        def __init__(self, provider):
            self.eth = SimpleNamespace(chain_id=chain_id)

    settings = SimpleNamespace(seller_key=SecretStr(DUMMY_KEY), rpc_url="http://rpc.invalid")
    monkeypatch.setattr(mod, "Settings", lambda: settings)
    monkeypatch.setattr(mod, "Web3", FakeWeb3)
    monkeypatch.setattr(mod, "Account", SimpleNamespace(from_key=from_key))
    with pytest.raises(SystemExit, match="Refusing"):
        mod.main()
    assert from_key.calls == []
    out = capsys.readouterr()
    assert no_key_in(out.out + out.err)


def test_deploy_script_needs_a_key(monkeypatch):
    """No key, no deployment."""
    mod = load_deploy_script()
    monkeypatch.setattr(mod, "Settings", lambda: SimpleNamespace(seller_key=None, rpc_url="x"))
    with pytest.raises(SystemExit, match="SELLER_KEY"):
        mod.main()
