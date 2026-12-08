from agenttrust.registry import MemoryRegistry
from agenttrust.validation import (
    MAX_FILE_BYTES,
    MemoryValidation,
    decode_file,
    encode_file,
    response_file,
)

OWNER, VALIDATOR, OTHER = "0x" + "a1" * 20, "0x" + "f1" * 20, "0x" + "0b" * 20


def setup():
    r = MemoryRegistry()
    agent = r.register(OWNER, "x")
    return r, MemoryValidation(r), agent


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
