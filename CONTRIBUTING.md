# Contributing to drf-sentinel

Thanks for helping. Bug reports about false positives are the most valuable contribution.

## Report a false positive or a missed issue

Open an issue with:
1. the drf-sentinel version (`drf-sentinel --version`),
2. the smallest code sample that reproduces it (a view, a serializer or a settings snippet),
3. what you expected and what drf-sentinel reported.

Please do not paste secrets or private code.

## Development setup

```bash
git clone https://github.com/vadim-cebanu/drf-sentinel.git
cd drf-sentinel
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## Adding a rule

1. Add the rule to `RULES` in `src/drf_sentinel/models.py` (id, title, severity, OWASP category, fix).
2. Implement the check in `src/drf_sentinel/rules.py`. When the code cannot be read with certainty
   (dynamic settings, unknown base classes), the check must stay silent instead of guessing.
3. Add tests in `tests/`: at least one case that must be reported and one similar case that must not.
4. Run the tool on a real DRF project and check every new finding by hand before opening a pull request.

## Pull requests

- One topic per pull request.
- `pytest -q` must pass.
- Keep runtime dependencies at zero.
