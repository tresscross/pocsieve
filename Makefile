PYTHON ?= python3
export PYTHONPATH := src

.PHONY: test collect sample enrich sheet summary pipeline

test:
	$(PYTHON) -m unittest discover -s tests -v

collect:
	$(PYTHON) -m pocsieve collect

sample:
	$(PYTHON) -m pocsieve sample --top 3 --random 12 --owner-cap 2

enrich:
	$(PYTHON) -m pocsieve enrich --workers 12

sheet:
	$(PYTHON) -m pocsieve sheet

summary:
	$(PYTHON) -m pocsieve summary

pipeline:
	$(PYTHON) -m pocsieve pipeline --workers 12
