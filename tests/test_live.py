"""Read-only checks against the real registries on Base Sepolia. Run with `pytest -m live`."""

import pytest

from agenteconomy import chain
from agenteconomy.registry import ChainRegistry

pytestmark = pytest.mark.live


def test_official_registries_are_wired_together():
    r = ChainRegistry.connect()
    assert r.w3.eth.chain_id == chain.CHAIN_ID
    assert (
        r.reputation.functions.getIdentityRegistry().call().lower()
        == chain.IDENTITY_REGISTRY.lower()
    )
