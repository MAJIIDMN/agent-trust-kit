"""ERC-8004 Validation Registry: an agent asks a validator to re-check its work, the validator scores it.

Reviews say how buyers felt; a validation says whether one specific answer was right, checked by a
party the reader chooses to trust. Here the agent's owner files a request naming a validator and a
request file (the tool call, the answer it sold and the payment); the validator re-derives the
answer from the source and responds 0-100 with a response file saying what it compared.

`MemoryValidation` reproduces the rules of the official `ValidationRegistryUpgradeable`: only the
agent's owner (or an approved operator) can request, the validator must be non-zero, a request hash
is used once, only the named validator responds, responses are at most 100, a validator may respond
again (the latest response wins), and `getSummary` averages the latest responses, optionally
filtered by validators and tag. `ChainValidation` calls a deployed registry with the official ABI.
The ERC-8004 team has not deployed this registry on public networks yet, so the address is a
parameter; `chain.VALIDATION_REGISTRY` is this project's own deployment of the official contract.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from eth_utils import keccak
from web3.logs import DISCARD

from agenteconomy import chain
from agenteconomy.feedback import DATA_URI, canonical
from agenteconomy.registry import Registry, RegistryError

ZERO_ADDRESS = "0x" + "00" * 20
ZERO_HASH = b"\x00" * 32
# Request and response files are small; refuse anything that is not, before decoding it.
MAX_FILE_BYTES = 16_384


@dataclass(frozen=True)
class Validation:
    request_hash: bytes
    agent_id: int
    validator: str
    request_uri: str = ""
    response: int | None = None  # None until the validator responds
    response_uri: str = ""
    response_hash: bytes = ZERO_HASH
    tag: str = ""
    block: int = 0  # of the latest response, or of the request before any


class ValidationRegistry(Protocol):
    def request(self, sender: str, validator: str, agent_id: int, request_uri: str,
                request_hash: bytes) -> Validation: ...  # fmt: skip
    def respond(self, sender: str, request_hash: bytes, response: int, response_uri: str = "",
                response_hash: bytes = ZERO_HASH, tag: str = "") -> Validation: ...  # fmt: skip
    def validations(self, agent_id: int) -> list[Validation]: ...
    def summary(
        self, agent_id: int, validators: list[str] | None = None, tag: str = ""
    ) -> tuple[int, int]: ...


@dataclass
class MemoryValidation:
    identity: Registry
    clock: int = 0
    _by_hash: dict[bytes, Validation] = field(default_factory=dict)
    _by_agent: dict[int, list[bytes]] = field(default_factory=dict)

    def request(
        self, sender: str, validator: str, agent_id: int, request_uri: str, request_hash: bytes
    ) -> Validation:
        if validator.lower() == ZERO_ADDRESS:
            raise RegistryError("bad validator")
        if request_hash in self._by_hash:
            raise RegistryError("exists")
        if self.identity.owner_of(agent_id) != sender.lower():
            raise RegistryError("Not authorized")
        v = Validation(request_hash, agent_id, validator.lower(), request_uri, block=self.clock)
        self._by_hash[request_hash] = v
        self._by_agent.setdefault(agent_id, []).append(request_hash)
        return v

    def respond(
        self,
        sender: str,
        request_hash: bytes,
        response: int,
        response_uri: str = "",
        response_hash: bytes = ZERO_HASH,
        tag: str = "",
    ) -> Validation:
        v = self._by_hash.get(request_hash)
        if v is None:
            raise RegistryError("unknown")
        if sender.lower() != v.validator:
            raise RegistryError("not validator")
        if not 0 <= response <= 100:
            raise RegistryError("resp>100")
        v = replace(v, response=response, response_uri=response_uri, response_hash=response_hash,
                    tag=tag, block=self.clock)  # fmt: skip
        self._by_hash[request_hash] = v
        return v

    def status(self, request_hash: bytes) -> Validation:
        if request_hash not in self._by_hash:
            raise RegistryError("unknown")
        return self._by_hash[request_hash]

    def validations(self, agent_id: int) -> list[Validation]:
        return [self._by_hash[h] for h in self._by_agent.get(agent_id, [])]

    def summary(
        self, agent_id: int, validators: list[str] | None = None, tag: str = ""
    ) -> tuple[int, int]:
        return summarize(self.validations(agent_id), validators, tag)


def summarize(
    rows: list[Validation], validators: list[str] | None = None, tag: str = ""
) -> tuple[int, int]:
    """The contract's `getSummary`: count and integer mean of the latest responses."""
    wanted = {v.lower() for v in validators or []}
    picked = [
        v.response
        for v in rows
        if v.response is not None
        and (not wanted or v.validator in wanted)
        and (not tag or v.tag == tag)
    ]
    return len(picked), (sum(picked) // len(picked) if picked else 0)


class ChainValidation:
    """A deployed `ValidationRegistryUpgradeable`. Writes need a funded testnet account."""

    def __init__(self, registry: Any, address: str = chain.VALIDATION_REGISTRY):
        """`registry` is a `ChainRegistry`: its web3, account and event scanning are reused."""
        self.registry = registry
        self.w3 = registry.w3
        self.contract = self.w3.eth.contract(address, abi=chain.abi("ValidationRegistry"))

    def _sender(self, sender: str, what: str) -> None:
        account = self.registry.account
        if account is None or sender.lower() != account.address.lower():
            raise RegistryError(f"On chain, the {what} is whoever sends the transaction.")

    def request(
        self, sender: str, validator: str, agent_id: int, request_uri: str, request_hash: bytes
    ) -> Validation:
        self._sender(sender, "requester")
        from web3 import Web3

        fn = self.contract.functions.validationRequest(
            Web3.to_checksum_address(validator), agent_id, request_uri, request_hash
        )
        receipt = self.registry._send(fn)
        (event,) = self.contract.events.ValidationRequest().process_receipt(receipt, errors=DISCARD)
        return Validation(bytes(event.args.requestHash), int(event.args.agentId),
                          event.args.validatorAddress.lower(), event.args.requestURI,
                          block=int(receipt.blockNumber))  # fmt: skip

    def respond(
        self,
        sender: str,
        request_hash: bytes,
        response: int,
        response_uri: str = "",
        response_hash: bytes = ZERO_HASH,
        tag: str = "",
    ) -> Validation:
        self._sender(sender, "validator")
        fn = self.contract.functions.validationResponse(
            request_hash, response, response_uri, response_hash, tag
        )
        receipt = self.registry._send(fn)
        (event,) = self.contract.events.ValidationResponse().process_receipt(
            receipt, errors=DISCARD
        )
        return _from_response(event, "")

    def validations(self, agent_id: int) -> list[Validation]:
        """Requests with their latest responses; URIs come from the events, as for feedback."""
        filters = {"agentId": agent_id}
        latest: dict[bytes, Validation] = {}
        for e in self.registry._logs(self.contract.events.ValidationRequest, filters):
            h = bytes(e.args.requestHash)
            latest[h] = Validation(h, agent_id, e.args.validatorAddress.lower(),
                                   e.args.requestURI, block=int(e.blockNumber))  # fmt: skip
        for e in self.registry._logs(self.contract.events.ValidationResponse, filters):
            h = bytes(e.args.requestHash)
            request_uri = latest[h].request_uri if h in latest else ""
            latest[h] = _from_response(e, request_uri)
        return list(latest.values())

    def summary(
        self, agent_id: int, validators: list[str] | None = None, tag: str = ""
    ) -> tuple[int, int]:
        from web3 import Web3

        count, avg = self.contract.functions.getSummary(
            agent_id, [Web3.to_checksum_address(v) for v in validators or []], tag
        ).call()
        return int(count), int(avg)


def _from_response(event: Any, request_uri: str) -> Validation:
    a = event.args
    return Validation(
        request_hash=bytes(a.requestHash),
        agent_id=int(a.agentId),
        validator=a.validatorAddress.lower(),
        request_uri=request_uri,
        response=int(a.response),
        response_uri=a.responseURI,
        response_hash=bytes(a.responseHash),
        tag=a.tag,
        block=int(event.get("blockNumber") or 0),
    )


def encode_file(body: dict[str, Any]) -> tuple[str, bytes]:
    """`(uri, keccak)` of a request or response file, as a base64 `data:` URI."""
    raw = canonical(body)
    return DATA_URI + base64.b64encode(raw).decode(), keccak(raw)


def decode_file(uri: str, expected_hash: bytes | None = None) -> dict[str, Any] | None:
    """The JSON object behind a `data:` URI, or None if malformed, too large or not matching."""
    if not uri.startswith(DATA_URI) or len(uri) > MAX_FILE_BYTES * 2:
        return None
    try:
        raw = base64.b64decode(uri[len(DATA_URI) :], validate=True)
        body = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(body, dict) or len(raw) > MAX_FILE_BYTES:
        return None
    if expected_hash is not None and keccak(raw) != expected_hash:
        return None
    return body


def request_file(
    agent_id: int, tool: str, arguments: dict[str, Any], answer: Any, payment_tx: str | None
) -> tuple[str, bytes]:
    """What the validator should re-check: the call, the answer that was sold, and its payment."""
    return encode_file(
        {
            "agentRegistry": chain.agent_registry_id(),
            "agentId": agent_id,
            "kind": "recheck-answer",
            "tool": tool,
            "arguments": arguments,
            "answer": answer,
            "paymentTx": payment_tx,
        }
    )


def response_file(
    request_hash: bytes, response: int, expected: Any, note: str
) -> tuple[str, bytes]:
    return encode_file(
        {"requestHash": "0x" + request_hash.hex(), "response": response, "expected": expected,
         "note": note}
    )  # fmt: skip
