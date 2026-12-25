# Each step reads what the previous one wrote. `make reproduce` needs no network beyond pip:
# it rebuilds every published number, table and figure from the frozen files in results/raw.
PY ?= python3
RUN = $(PY) -m patchpresence

.PHONY: install test lint data collect verify-units signatures measure freeze compare report reproduce spot-check all

install:
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest -q

lint:
	$(PY) -m ruff check src tests

data:                    ## both advisory databases at the pinned commits (network)
	bash scripts/fetch_data.sh

collect: data            ## advisories -> units (.cache/work/units.jsonl)
	$(RUN) collect

verify-units: collect    ## a fresh collect must give the frozen units
	$(RUN) verify-units

signatures:              ## fetch every fixing commit, compute patch signatures (network, ~10 min)
	$(RUN) signatures

measure:                 ## read released files on PyPI with HTTP range requests (network, ~30 min, ~21 GB)
	$(RUN) measure

freeze:                  ## .cache/work -> results/raw (deterministic gzip)
	$(RUN) freeze

compare:                 ## claims against released files, from results/raw only
	$(RUN) compare

report:                  ## figures, docs/RESULTS.md, README block
	$(RUN) report

reproduce: compare report

spot-check:              ## re-derive a seeded sample of signatures and counts from the network
	$(RUN) spot-check

all: collect signatures measure freeze compare report
