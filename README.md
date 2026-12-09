# drf-sentinel

Static security checks for **Django REST Framework** projects, mapped to the
[OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/).

> **Disclaimer.** drf-sentinel is a static analysis tool. It helps find common issues; it does not
> guarantee that an API is secure and is not a replacement for a penetration test or a code review.

drf-sentinel reads your source code. It does not run your app or send any request.
Because it knows how DRF works (permission_classes, DEFAULT_PERMISSION_CLASSES, get_queryset,
ModelSerializer Meta, settings split into base/production), it reports concrete lines
and skips the generic noise a black-box scanner produces.

```text
conduit/apps/articles/views.py:144: [MEDIUM] DRF005 Object endpoint is not scoped to the requesting user (possible BOLA)
    CommentsDestroyAPIView: any user passing IsAuthenticatedOrReadOnly can modify other users' Comment objects
    OWASP: API1:2023 Broken Object Level Authorization
    Fix:   Override get_queryset() to filter by request.user ...
```

### See it in action

[drf-sentinel-demo](https://github.com/vadim-cebanu/drf-sentinel-demo) runs the GitHub Action on the
RealWorld Conduit API. Results appear in GitHub Code Scanning:

![drf-sentinel alerts in GitHub Code Scanning](docs/code-scanning.png)

## Install

```bash
pip install git+https://github.com/vadim-cebanu/drf-sentinel.git@v1.0.2
```

Python 3.10+. No runtime dependencies (tomli on Python 3.10 only). drf-sentinel never imports
Django or DRF, so it works with any Django / DRF version whose code style it can read.

## Usage

```bash
drf-sentinel                      # scan the current folder
drf-sentinel path/to/project --fail-on medium
drf-sentinel . --format json -o report.json
drf-sentinel . --format sarif -o drf-sentinel.sarif
drf-sentinel --list-rules
```

Exit codes: `0` no blocking findings, `1` findings at or above `--fail-on` (default `high`), `2` usage error.

## Rules

| ID | Severity | What it finds | OWASP API 2023 |
|---|---|---|---|
| DRF001 | medium | View sets `AllowAny` or an empty `permission_classes = []` | API2 |
| DRF002 | high | View without `permission_classes` while the effective default is `AllowAny` (also DRF's own default when nothing is configured) | API5 |
| DRF003 | medium | `ModelSerializer` with `fields = "__all__"` | API3 |
| DRF004 | low | `ModelSerializer` with `exclude` | API3 |
| DRF005 | medium | Retrieve/update/delete view whose queryset is not scoped to `request.user` and that only has non-object permissions (possible BOLA) | API1 |
| DRF006 | low | No throttling configured anywhere | API4 |
| DRF007 | medium | Login / register / password / token endpoint without throttling (incl. SimpleJWT `TokenObtainPairView` and `obtain_auth_token` routed in urls.py) | API4 |
| DJ001 | medium | `DEBUG = True` hardcoded outside dev settings | API8 |
| DJ002 | medium | `CORS_ALLOW_ALL_ORIGINS = True` | API8 |
| DJ003 | medium | `ALLOWED_HOSTS = ["*"]` | API8 |
| DJ004 | high | Hardcoded `SECRET_KEY`, or a hardcoded fallback in `os.environ.get(...)` | API8 |
| DJ005 | high | `CsrfViewMiddleware` missing from `MIDDLEWARE` | API8 |
| DJ006 | medium | `csrf_exempt` used | API8 |

### How it keeps false positives low

- Permissions are resolved through your own base classes and mixins, across files.
- Settings are found by name (`settings.py`, `settings/`) **and** by content (`config/django/base.py`).
- A value overridden in a production file (`production.py`, `prod.py`) wins over the base file.
- Dev settings (`dev.py`, `local.py`, `test.py`) are not flagged for DEBUG, CORS, ALLOWED_HOSTS or SECRET_KEY.
- If REST_FRAMEWORK is built dynamically, drf-sentinel does not guess. It stays silent.
- Custom permission classes (e.g. `IsOwner`) are trusted to handle object access.
- When a view reads `request.user` in its methods, DRF005 is reported with **low confidence** (`--no-low-confidence` hides those).
- Test files (`tests/`, `test_*.py`) are skipped unless you pass `--include-tests`.

## How it compares

| Tool | Type | What it is good at |
|---|---|---|
| **drf-sentinel** | static, DRF-specific | Permission and object-scoping mistakes that only make sense if you know DRF: missing `permission_classes` with an AllowAny default, detail views not scoped to `request.user`, `fields = "__all__"` |
| Bandit / Semgrep / CodeQL | static, generic | General Python issues: `eval`, unsafe YAML, SQL built with strings, `extra()` / `raw()` |
| StackHawk, Pynt, Escape, OWASP ZAP | dynamic (DAST) | Testing the running API: real requests, authentication flows, runtime behaviour |

They are complementary. Run Bandit for generic Python issues, drf-sentinel for DRF logic,
and a DAST tool against a staging environment.

## Accuracy

Tested on 5 open source DRF projects (Django-Styleguide-Example, django-oscar-api,
RealWorld/Conduit, NetBox, the official DRF tutorial; 1,034 Python files scanned).
drf-sentinel reported 75 findings. On review, every finding matched the code: for example, each
of the 35 DRF002 findings is a view without `permission_classes` in a project whose settings do
not set `DEFAULT_PERMISSION_CLASSES`.

Matching the code is not the same as being a vulnerability. Some findings describe intentional
choices, like a public login endpoint or a hardcoded `SECRET_KEY` in a demo project.
Those are what the suppression comment is for.

Found a false positive? Please open an issue with a minimal code sample.

## Suppress a finding

```python
class RegisterView(CreateAPIView):  # drf-sentinel: ignore[DRF001]
    permission_classes = [AllowAny]
```

`# drf-sentinel: ignore` without codes silences every rule on that line.
`# drf-sentinel: ignore-file` in the first 5 lines skips a whole file.

## Configuration (pyproject.toml)

```toml
[tool.drf-sentinel]
fail-on = "medium"
min-severity = "low"
exclude = ["scripts/*", "legacy/*"]
disable = ["DRF006"]
no-low-confidence = false
include-tests = false
```

Command line flags are applied on top of the file (`--exclude` and `--disable` add to the lists).

## GitHub Action

```yaml
name: API security
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only needed for upload-sarif
jobs:
  drf-sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: vadim-cebanu/drf-sentinel@v1.0.2
        with:
          path: "."
          fail-on: "high"
          upload-sarif: "true"
```

Findings appear in the repository's **Security** tab, under **Code scanning**.

## Limits

drf-sentinel is a static analyzer. It cannot prove that an endpoint is exploitable, and it
can miss authorization logic that lives outside the view (middleware, routers, services).
Treat medium/low findings as review items. A dynamic check (two test users trying to read
each other's objects) is planned.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT