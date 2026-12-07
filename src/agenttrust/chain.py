"""Base Sepolia addresses: the official ERC-8004 registries and Circle's test USDC."""

from __future__ import annotations

import json
from functools import cache
from importlib.resources import files
from typing import Any

CHAIN_ID = 84532
NETWORK = f"eip155:{CHAIN_ID}"
# sepolia.base.org refuses eth_getLogs (HTTP 413), which reading feedback needs.
RPC_URL = "https://base-sepolia-rpc.publicnode.com"
EXPLORER = "https://sepolia.basescan.org"

# Deployed by the ERC-8004 team at the same vanity addresses on every testnet.
IDENTITY_REGISTRY = "0x8004A818BFB912233c491871b3d84c89A494BD9e"
REPUTATION_REGISTRY = "0x8004B663056A597Dffe9eCcC1965A193B7388713"
# The ERC-8004 team has not deployed the Validation Registry yet; this is the official contract
# (ValidationRegistryUpgradeable behind an ERC1967 proxy) deployed by this project, see
# scripts/deploy_validation.py.
VALIDATION_REGISTRY = "0x19521306928A9C3c9213bfA3C5c2937a6176d4e5"
VALIDATION_REGISTRY_BLOCK = 68716756
# Where `agent-economy index` starts scanning: just before this project's first agent (#11147).
INDEX_FROM_BLOCK = 68_681_000
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
USDC_DECIMALS = 6


def agent_registry_id(chain_id: int = CHAIN_ID, registry: str = IDENTITY_REGISTRY) -> str:
    """`{namespace}:{chainId}:{identityRegistry}`, how ERC-8004 files name a registry."""
    return f"eip155:{chain_id}:{registry}"


@cache
def abi(name: str) -> list[dict[str, Any]]:
    """ABI of an official registry, copied from github.com/erc-8004/erc-8004-contracts."""
    return json.loads(files("agenteconomy.abis").joinpath(f"{name}.json").read_text())
