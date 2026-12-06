# Contributing

Use Python 3.12. Install development dependencies in a virtual environment and run these commands from the repository root.

```sh
python -m pip install -e . -r requirements-dev.txt
ruff check .
ruff format --check .
mypy --strict src tests
pytest
python -m pytest tests/test_corpus.py -k corpus_cli
```

Keep changes focused. Describe the behavior change and the checks run in the pull request. Include positive and negative tests for detector changes and update snapshots when the Markdown format changes. Use synthetic values in fixtures.
