PYTHON ?= python

.PHONY: test quickstart validate-example clean

test:
	$(PYTHON) -m unittest discover -s tests -t .

quickstart:
	$(PYTHON) examples/quickstart.py

validate-example:
	$(PYTHON) -m avds validate examples/policy.wsus.example.json

clean:
	$(PYTHON) -c "from pathlib import Path; import shutil; [shutil.rmtree(p) for d in ('avds', 'examples', 'tests') for p in Path(d).rglob('__pycache__') if p.is_dir() and not p.is_symlink()]"
