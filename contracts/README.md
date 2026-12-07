# Contracts

The ERC-8004 team has deployed the Identity and Reputation registries on Base Sepolia, but not
the Validation Registry. This folder deploys the official one so the validation path can run:

- `ValidationRegistryUpgradeable.sol`: copied unchanged from
  [erc-8004/erc-8004-contracts](https://github.com/erc-8004/erc-8004-contracts) (MIT).
- `Bootstrap.sol`: a placeholder UUPS implementation that sets the proxy owner. The official
  `initialize` is `reinitializer(2) onlyOwner`, so the proxy needs an owner first; upstream uses
  `MinimalUUPS` with the team's address for the same purpose.
- `build.json`: ABI and bytecode compiled with solc 0.8.24 (optimizer 200 runs, via IR, cancun),
  OpenZeppelin 5.4.0. Rebuild with `npm ci && npm run build` here.

`scripts/deploy_validation.py` deploys Bootstrap, an ERC1967 proxy pointing at it, the
ValidationRegistry implementation, then upgrades the proxy and initializes it with the official
Identity Registry. Testnet only.
