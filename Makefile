RUN = uv run --no-sync

.PHONY: help setup lint test simulate demo demo-live balances

help:             ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

setup:            ## install the package and dev tools
	uv sync
	@test -f .env || cp .env.example .env

lint:             ## ruff check and format check
	$(RUN) ruff check .
	$(RUN) ruff format --check .

test:             ## offline tests (live ones: uv run pytest -m live)
	$(RUN) pytest

simulate:         ## market simulation, writes runs/simulation.md
	$(RUN) agent-economy simulate -o runs/simulation.md

demo:             ## offline end to end: x402 with a local facilitator, in-memory registry
	$(RUN) agent-economy demo -o runs/demo.md

demo-live:        ## Base Sepolia: needs funded testnet keys and `make serve-paid` in mcp-open-data
	$(RUN) agent-economy demo --live -o runs/demo-live.md

balances:         ## testnet ETH and USDC of the wallets in .env
	$(RUN) agent-economy balances
