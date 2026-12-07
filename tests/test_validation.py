import httpx
import pytest

from agenteconomy.registry import MemoryRegistry, RegistryError
from agenteconomy.validation import (
    MAX_FILE_BYTES,
    MemoryValidation,
    decode_file,
    encode_file,
    request_file,
    response_file,
)
from agenteconomy.validator import BadRequest, compare, parse_arguments, recheck

OWNER, VALIDATOR, OTHER = "0x" + "a1" * 20, "0x" + "f1" * 20, "0x" + "0b" * 20


def setup():
    r = MemoryRegistry()
    agent = r.register(OWNER, "x")
    return r, MemoryValidation(r), agent


def test_contract_rules():
    _, v, agent = setup()
    uri, h = request_file(agent, "t", {"a": 1}, [1], "0x01")
    with pytest.raises(RegistryError, match="Not authorized"):
        v.request(OTHER, VALIDATOR, agent, uri, h)
    with pytest.raises(RegistryError, match="bad validator"):
        v.request(OWNER, "0x" + "00" * 20, agent, uri, h)
    v.request(OWNER, VALIDATOR, agent, uri, h)
    with pytest.raises(RegistryError, match="exists"):
        v.request(OWNER, VALIDATOR, agent, uri, h)
    with pytest.raises(RegistryError, match="not validator"):
        v.respond(OWNER, h, 100)
    with pytest.raises(RegistryError, match="resp>100"):
        v.respond(VALIDATOR, h, 101)
    with pytest.raises(RegistryError, match="unknown"):
        v.respond(VALIDATOR, b"\x09" * 32, 50)
    assert v.summary(agent) == (0, 0)  # requested, not answered
    v.respond(VALIDATOR, h, 40, tag="recheck")
    v.respond(VALIDATOR, h, 90, tag="recheck")  # the latest response wins
    assert v.status(h).response == 90
    assert v.summary(agent) == (1, 90)
    assert v.summary(agent, [OTHER]) == (0, 0)
    assert v.summary(agent, tag="other") == (0, 0)


def test_summary_is_integer_mean():
    _, v, agent = setup()
    for i, resp in enumerate((100, 0, 1)):
        h = bytes([i + 1]) * 32
        v.request(OWNER, VALIDATOR, agent, "", h)
        v.respond(VALIDATOR, h, resp)
    assert v.summary(agent) == (3, 33)


def test_files_round_trip_and_reject_tampering():
    uri, h = response_file(b"\x01" * 32, 100, [{"v": 1}], "ok")
    assert decode_file(uri, h)["note"] == "ok"
    assert decode_file(uri, b"\x02" * 32) is None
    assert decode_file("https://example.com/x.json") is None
    big, _ = encode_file({"pad": "x" * (MAX_FILE_BYTES + 1)})
    assert decode_file(big) is None
    not_object, _ = encode_file({"a": 1})
    assert decode_file(not_object.replace("eyJ", "WzE", 1)) is None


@pytest.mark.parametrize(
    "args",
    [
        {"indicator_id": "SP.POP.TOTL\n", "countries": ["IDN"]},
        {"indicator_id": "../../x", "countries": ["IDN"]},
        {"indicator_id": "SP.POP.TOTL", "countries": ["IDN;BRA"]},
        {"indicator_id": "SP.POP.TOTL", "countries": ["idn"]},
        {"indicator_id": "SP.POP.TOTL", "countries": []},
        {"indicator_id": "SP.POP.TOTL", "countries": ["IDN"] * 21},
        {"indicator_id": "SP.POP.TOTL", "countries": ["IDN"], "most_recent": True},
        {"indicator_id": "SP.POP.TOTL", "countries": ["IDN"], "most_recent": 51},
        {"indicator_id": 7, "countries": ["IDN"]},
    ],
)
def test_validator_refuses_unsafe_arguments(args):
    with pytest.raises(BadRequest):
        parse_arguments(args)


def test_compare_counts_exact_rows():
    truth = [{"country_iso3": "IDN", "year": 2024, "value": 10.0},
             {"country_iso3": "IDN", "year": 2023, "value": None}]  # fmt: skip
    assert compare(truth, truth) == (100, "2 of 2 rows match the source")
    doubled = [{**truth[0], "value": 20.0}, truth[1]]
    assert compare(doubled, truth)[0] == 50
    padded = [*truth, {"country_iso3": "IDN", "year": 1900, "value": 1}]
    assert compare(padded, truth)[0] == 67  # extra rows dilute the match
    assert compare([{"junk": True}], truth)[0] == 0
    assert compare(truth, [])[0] == 0


def test_recheck_only_calls_the_world_bank():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        body = [{"page": 1}, [{"countryiso3code": "IDN", "date": "2024", "value": 5,
                               "country": {"id": "ID"}}]]  # fmt: skip
        return httpx.Response(200, json=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    args = {"indicator_id": "SP.POP.TOTL", "countries": ["IDN"], "most_recent": 1}
    response, expected, _ = recheck(
        args, [{"country_iso3": "IDN", "year": 2024, "value": 5}], client
    )
    assert response == 100 and expected[0]["value"] == 5
    assert seen[0].host == "api.worldbank.org"
    assert seen[0].path == "/v2/country/IDN/indicator/SP.POP.TOTL"
