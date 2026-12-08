# agent-trust-kit

A reusable trust layer for AI agents that pay each other. It reads and writes the [ERC-8004](https://eips.ethereum.org/EIPS/eip-8004) registries, counts a review only when it cites a real [x402](https://www.x402.org/) payment, and scores agents with rules that hold up against sybil attacks.

Package: `agenttrust`. Testnet only (Base Sepolia, Circle's test USDC).

| Module | What it gives you |
|---|---|
| `chain` | Base Sepolia addresses: the official Identity and Reputation registries, a deployment of the official Validation Registry, USDC; the official ABIs |
| `registry` | `MemoryRegistry` (the contract rules, in memory, for tests and simulations) and `ChainRegistry` (the deployed contracts; refuses to sign off Base Sepolia) |
| `feedback` | The spec's off-chain feedback file with `proofOfPayment`, as a `data:` URI plus its keccak-256 `feedbackHash` (16 KB cap) |
| `receipts` | `verify`: a review counts if its file matches the hash, names exactly `eip155:84532:<client>` and the agent, and its transaction moved USDC from the client to the agent's wallet; one review per payment |
| `trust` | `TrustScorer` with five methods: `naive`, `receipts`, `reviewers`, `personal`, `validated` |
| `validation` | Validation Registry clients (`MemoryValidation`, `ChainValidation`) and request/response files |
| `indexer` | Incremental SQLite index of feedback, revocation and validation events, with registry views that read from it |

`contracts/` holds the official `ValidationRegistryUpgradeable` source, a bootstrap UUPS implementation and a compiled build; `scripts/deploy_validation.py` deploys your own copy.

Projects built on it:

| Project | What it adds |
|---|---|
| [agent-economy](https://github.com/MAJIIDMN/agent-economy) | A market simulation of the scoring rules under five attacks, a World Bank re-check validator, offline and live demos |

## Use it

```toml
[project]
dependencies = ["agent-trust-kit"]

[tool.uv.sources]
agent-trust-kit = { git = "https://github.com/MAJIIDMN/agent-trust-kit", tag = "v0.1.0" }
```

Score an agent from the chain:

```python
from agenttrust.receipts import ChainLookup
from agenttrust.registry import ChainRegistry
from agenttrust.trust import TrustScorer

# Read-only without a key. Scans default to the last ~4.6 days; agent #11147 registered
# just after block 68,681,000.
registry = ChainRegistry.connect(from_block=68_681_000)
lookup = ChainLookup(registry.w3)
scorer = TrustScorer(registry, lookup, method="receipts")
print(scorer.scores([11147])[11147].value)       # 62.5: four paid reviews by one buyer
```

For many agents or repeated reads, sync an `Indexer(registry, "index.sqlite", start_block=...)` and pass `IndexedRegistry(indexer)` instead of the live registry.

## Scoring methods

| Method | Counts | Weight per rater | Defeated by |
|---|---|---|---|
| `naive` | every review (what `getSummary` averages) | one per review | free fake reviews |
| `receipts` | reviews with a verified payment, one per payment | one vote per rater | wash trading, partly |
| `reviewers` | as `receipts` | money the rater paid to agents of other owners | sybils that buy from honest sellers |
| `personal` | as `receipts`, per viewer | own experience, agreement with the viewer on common agents, one trusted hop, decay | bait-and-switch, partly |
| `validated` | `personal` plus responses from validators the viewer trusts | validator responses weigh more | sellers that never submit bad work |

Every review's value is clamped to 0–100 before weighting, so one paid review of 1e38 cannot set a score.

## Deploy a Validation Registry

The ERC-8004 team has not deployed the Validation Registry. `chain.VALIDATION_REGISTRY` points at a deployment of the unchanged official contract; to own one:

```bash
DEPLOYER_KEY=0x... uv run python scripts/deploy_validation.py
```

It refuses any chain but Base Sepolia, and prints the proxy address and block, never the key. Pass the address to `ChainValidation(registry, address)`.

## Develop

```bash
make setup
make lint test   # offline
make test-live   # read-only checks against Base Sepolia
```

The tests include an adversarial suite (`tests/test_security.py`): hash and address spelling tricks, fake tokens, reverted transfers, replay across agents, hostile feedback files, score bounds and the chain guard.

## License

MIT
