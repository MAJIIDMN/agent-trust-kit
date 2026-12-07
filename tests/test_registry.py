import pytest

from agenteconomy.registry import Feedback, MemoryRegistry, RegistryError, summarize

OWNER, CLIENT, OTHER = "0x" + "aa" * 20, "0x" + "bb" * 20, "0x" + "cc" * 20


def test_register_counts_from_zero_and_wallet_starts_as_owner():
    r = MemoryRegistry()
    assert r.register(OWNER, "data:a") == 0
    assert r.register(OTHER, "data:b") == 1
    assert r.agent_wallet(0) == r.owner_of(0) == OWNER
    assert r.agent_uri(1) == "data:b"


def test_owner_cannot_rate_its_own_agent():
    r = MemoryRegistry()
    r.register(OWNER, "u")
    with pytest.raises(RegistryError, match="Self-feedback"):
        r.give_feedback(OWNER.upper().replace("0X", "0x"), 0, 100)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [({"value_decimals": 19}, "decimals"), ({"value": 10**39}, "too large")],
)
def test_contract_limits(kwargs, message):
    r = MemoryRegistry()
    r.register(OWNER, "u")
    with pytest.raises(RegistryError, match=message):
        r.give_feedback(CLIENT, 0, **{"value": 1, **kwargs})


def test_unknown_agent_reverts_like_erc721():
    with pytest.raises(RegistryError, match="Nonexistent"):
        MemoryRegistry().give_feedback(CLIENT, 3, 1)


def test_feedback_index_is_per_client_and_one_based():
    r = MemoryRegistry()
    r.register(OWNER, "u")
    assert [r.give_feedback(CLIENT, 0, 1).index for _ in range(2)] == [1, 2]
    assert r.give_feedback(OTHER, 0, 1).index == 1
    assert r.clients(0) == [CLIENT, OTHER]


def test_summary_needs_clients_and_filters_by_tag():
    r = MemoryRegistry()
    r.register(OWNER, "u")
    r.give_feedback(CLIENT, 0, 80, tag1="accuracy")
    r.give_feedback(OTHER, 0, 20, tag1="speed")
    with pytest.raises(RegistryError, match="clientAddresses required"):
        r.summary(0, [])
    assert r.summary(0, [CLIENT, OTHER]) == (2, 50.0)
    assert r.summary(0, [CLIENT, OTHER], tag1="accuracy") == (1, 80.0)


def test_summary_uses_the_most_common_precision_like_the_contract():
    rows = [
        Feedback(0, CLIENT, 1, 9977, 2),  # 99.77
        Feedback(0, CLIENT, 2, 9000, 2),  # 90.00
        Feedback(0, CLIENT, 3, 95, 0),  # 95
    ]
    count, value = summarize(rows)
    assert count == 3
    assert value == pytest.approx(94.92)  # mean 94.9233..., truncated at 2 decimals
