"""ERC-8004 feedback files with an x402 proof of payment, stored on chain as `data:` URIs.

The file follows the spec's off-chain feedback structure. `proofOfPayment` names the payer, the
payee, the chain and the settlement transaction, so anyone can check that the rater paid the agent
before rating it. The file travels as a base64 `data:` URI in `feedbackURI`, so nothing has to be
hosted, and `feedbackHash` is its keccak-256, which the contract emits next to it.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from eth_utils import keccak
from pydantic import BaseModel, ConfigDict, Field

from agenteconomy import chain

DATA_URI = "data:application/json;base64,"
# Real feedback files are well under 2 KB; anything far larger is refused before it is decoded.
MAX_FILE_BYTES = 16_384


class ProofOfPayment(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    from_address: str = Field(alias="fromAddress")
    to_address: str = Field(alias="toAddress")
    chain_id: str = Field(alias="chainId")
    tx_hash: str = Field(alias="txHash")


class FeedbackFile(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="allow")

    agent_registry: str = Field(alias="agentRegistry")
    agent_id: int = Field(alias="agentId")
    client_address: str = Field(alias="clientAddress")
    created_at: str = Field(alias="createdAt")
    value: int
    value_decimals: int = Field(0, alias="valueDecimals")
    tag1: str = ""
    tag2: str = ""
    endpoint: str = ""
    mcp: dict[str, str] | None = None
    proof_of_payment: ProofOfPayment | None = Field(None, alias="proofOfPayment")


def build(
    agent_id: int,
    client: str,
    value: int,
    *,
    payment: ProofOfPayment | None,
    tag1: str = "",
    tag2: str = "",
    endpoint: str = "",
    tool: str | None = None,
    registry: str | None = None,
    chain_id: int = chain.CHAIN_ID,
    now: datetime | None = None,
) -> FeedbackFile:
    return FeedbackFile(
        agent_registry=registry or chain.agent_registry_id(chain_id),
        agent_id=agent_id,
        client_address=f"eip155:{chain_id}:{client}",
        created_at=(now or datetime.now(UTC)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        value=value,
        tag1=tag1,
        tag2=tag2,
        endpoint=endpoint,
        mcp={"tool": tool} if tool else None,
        proof_of_payment=payment,
    )


def encode(file: FeedbackFile) -> tuple[str, bytes]:
    """`(feedbackURI, feedbackHash)` for `giveFeedback`."""
    raw = canonical(file.model_dump(by_alias=True, exclude_none=True))
    return DATA_URI + base64.b64encode(raw).decode(), keccak(raw)


def decode(uri: str, expected_hash: bytes | None = None) -> FeedbackFile | None:
    """The file behind a `data:` URI, or None if it is missing, malformed or does not match the hash."""
    if not uri.startswith(DATA_URI) or len(uri) > MAX_FILE_BYTES * 2:
        return None
    try:
        raw = base64.b64decode(uri[len(DATA_URI) :], validate=True)
        if len(raw) > MAX_FILE_BYTES:
            return None
        file = FeedbackFile.model_validate(json.loads(raw))
    except (ValueError, RecursionError):
        return None
    if expected_hash is not None and keccak(raw) != expected_hash:
        return None
    return file


def canonical(data: dict[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def registration_file(
    name: str,
    description: str,
    *,
    mcp_endpoint: str | None,
    agent_id: int | None = None,
    wallet: str | None = None,
    chain_id: int = chain.CHAIN_ID,
) -> str:
    """An agent registration file (`registration-v1`) as a `data:` URI for `register(agentURI)`."""
    services: list[dict[str, str]] = []
    if mcp_endpoint:
        services.append({"name": "MCP", "endpoint": mcp_endpoint, "version": "2025-06-18"})
    if wallet:
        services.append({"name": "agentWallet", "endpoint": f"eip155:{chain_id}:{wallet}"})
    body: dict[str, Any] = {
        "type": "https://eips.ethereum.org/EIPS/eip-8004#registration-v1",
        "name": name,
        "description": description,
        "services": services,
        "x402Support": True,
        "active": True,
        "supportedTrust": ["reputation"],
        "registrations": []
        if agent_id is None
        else [{"agentId": agent_id, "agentRegistry": chain.agent_registry_id(chain_id)}],
    }
    return DATA_URI + base64.b64encode(canonical(body)).decode()
