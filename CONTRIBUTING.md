# Contributing

Thanks for taking an interest in `document-intelligence-os`.

## Development setup

```bash
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -v
python scripts/check_repo.py
```

## Contribution guidelines

- Keep the core package dependency-free (Python 3.11+ standard library only).
- Preserve all zero-value boundary invariants (`providerCalls`, `llmCalls`, `cloudWrites`, `automaticPromotions`, `rawSourceBodiesPersisted`).
- Never commit personal data, real client documents, API keys, or local filesystem paths.
- Use fictional fixtures for examples and tests.
- Run both `python -m unittest discover -s tests -v` and `python scripts/check_repo.py` before opening a pull request.
