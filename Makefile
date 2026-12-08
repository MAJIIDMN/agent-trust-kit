RUN = uv run --no-sync

.PHONY: help setup lint test test-live

help:             ## list targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

setup:            ## install the package and dev tools
	uv sync

lint:             ## ruff check and format check
	$(RUN) ruff check .
	$(RUN) ruff format --check .

test:             ## offline tests
	$(RUN) pytest

test-live:        ## read-only checks against the deployed registries on Base Sepolia
	$(RUN) pytest -m live
