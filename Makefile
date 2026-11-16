# Thin wrapper. Everything here is `python demo.py` or pytest.
.PHONY: demo check json test

demo:
	python demo.py

check:
	python demo.py --check

json:
	python demo.py --json

test:
	python -m pytest -q
