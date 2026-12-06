# Contributing

Use Python 3.12. Install development dependencies in a virtual environment and run these commands from the repository root.

```sh
python -m pip install -e . -r requirements-dev.txt
ruff check .
ruff format --check .
mypy --strict src tests
pytest
```

## Test corpus

Fixtures under `tests/corpus` use synthetic values and placeholders such as `{{API_KEY}}`. `tests/fixture_values.py` assembles credential shapes from fragments at runtime to keep scanner-matching values out of the repository. Each adjacent `.md` snapshot shows the expected archive for the expanded input.

The `pytest` suite includes the installed CLI check for fixture values in its output, reports, and state. Detector changes need positive and negative cases. Update snapshots when the expected Markdown changes.
