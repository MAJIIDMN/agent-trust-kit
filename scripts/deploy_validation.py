"""Deploy the official ERC-8004 ValidationRegistry on Base Sepolia behind a UUPS proxy. Testnet only.

    DEPLOYER_KEY=0x... uv run python scripts/deploy_validation.py   # RPC_URL is optional

Steps: Bootstrap implementation, ERC1967 proxy initialized with the deployer as owner,
ValidationRegistry implementation, then `upgradeToAndCall(impl, initialize(identityRegistry))`.
Prints the proxy address and its deployment block; never prints the key.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from eth_account import Account
from web3 import Web3

from agenttrust import chain

BUILD = json.loads((Path(__file__).parents[1] / "contracts" / "build.json").read_text())


@dataclass
class Settings:
    """From the environment: a testnet key that pays for the deployment, and the RPC."""

    deployer_key: str | None = field(default_factory=lambda: os.environ.get("DEPLOYER_KEY") or None)
    rpc_url: str = field(default_factory=lambda: os.environ.get("RPC_URL", chain.RPC_URL))


def send(w3: Web3, account: Any, tx: dict[str, Any]) -> Any:
    """Sign, send and wait. EIP-7702 accounts allow one transaction in flight, so retry on that."""
    for attempt in range(20):
        tx = {**tx, "from": account.address, "chainId": w3.eth.chain_id,
              "nonce": w3.eth.get_transaction_count(account.address, "pending")}  # fmt: skip
        tx.setdefault("gas", int(w3.eth.estimate_gas(tx) * 1.2))
        try:
            h = w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
        except Exception as e:
            if "in-flight" in str(e) and attempt < 19:
                time.sleep(3)
                continue
            raise
        receipt = w3.eth.wait_for_transaction_receipt(h, timeout=180)
        if receipt.status != 1:
            raise RuntimeError(f"reverted: {h.hex()}")
        print(f"  {chain.EXPLORER}/tx/0x{h.hex().removeprefix('0x')}")
        return receipt
    raise RuntimeError("could not send")


def deploy(w3: Web3, account: Any, name: str, *args: Any) -> tuple[str, int]:
    c = w3.eth.contract(abi=BUILD[name]["abi"], bytecode=BUILD[name]["bytecode"])
    receipt = send(w3, account, c.constructor(*args).build_transaction({"from": account.address}))
    print(f"{name}: {receipt.contractAddress}")
    return receipt.contractAddress, receipt.blockNumber


def main() -> None:
    s = Settings()
    if s.deployer_key is None:
        raise SystemExit("Set DEPLOYER_KEY (a testnet key) in the environment.")
    w3 = Web3(Web3.HTTPProvider(s.rpc_url))
    if w3.eth.chain_id != chain.CHAIN_ID:
        raise SystemExit(f"Refusing: chain {w3.eth.chain_id} is not Base Sepolia.")
    account = Account.from_key(s.deployer_key)
    print(f"deployer: {account.address}")

    bootstrap, _ = deploy(w3, account, "bootstrap")
    boot = w3.eth.contract(abi=BUILD["bootstrap"]["abi"])
    init = boot.encode_abi("initialize", [account.address])
    proxy, block = deploy(w3, account, "proxy", bootstrap, init)
    impl, _ = deploy(w3, account, "validation")

    registry = w3.eth.contract(abi=BUILD["validation"]["abi"])
    data = registry.encode_abi("initialize", [chain.IDENTITY_REGISTRY])
    upgradable = w3.eth.contract(proxy, abi=BUILD["bootstrap"]["abi"])
    send(w3, account, upgradable.functions.upgradeToAndCall(impl, data).build_transaction(
        {"from": account.address}))  # fmt: skip

    live = w3.eth.contract(proxy, abi=BUILD["validation"]["abi"])
    assert live.functions.getIdentityRegistry().call() == chain.IDENTITY_REGISTRY
    print(f'\nVALIDATION_REGISTRY = "{proxy}"\nVALIDATION_REGISTRY_BLOCK = {block}')


if __name__ == "__main__":
    main()
