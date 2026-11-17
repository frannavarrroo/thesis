# Repository Guidelines

## Project Structure & Module Organization

Source lives in `src/ctf_harness/`: `contracts/` defines Pydantic records and enums,
`config.py` inspects configuration, `ports.py` defines injectable interfaces, and
`testing/` provides offline doubles. Tests live in `tests/unit/` and `tests/contracts/`;
synthetic fixtures belong in `tests/fixtures/`.

Deployment examples, lab manifests, component catalogues, and future prompt assets
live in `config/`, `manifests/`, `catalogues/`, and `prompts/`. Read
`requirements-revised.md`, `docs/architecture.md`, and `docs/verification-matrix.md`
before changing behavior. The current milestone provides contracts and inspection;
live execution and policy enforcement remain deferred.

## Build, Test, and Development Commands

Use Python 3.12 (baseline: 3.12.3) and a local virtual environment:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/dev.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
sh scripts/check.sh
.venv/bin/python -m build --no-isolation
```

The check script runs Ruff lint/format checks, strict mypy, and pytest. Build produces
wheel/source archives. Inspect local examples with:

```sh
CTF_HARNESS_CONFIG=config/deployment.example.toml .venv/bin/ctf-harness check-config
```

Regenerate both dependency locks using the README workflow when dependencies change.

## Coding Style & Naming Conventions

Use four-space indentation, type annotations, `snake_case` functions/modules, and
`PascalCase` classes. Ruff enforces imports and a 100-character line limit; format
with `.venv/bin/python -m ruff format src tests`. Keep serialized records separate
from runtime handles and restrict node outputs to authorized proposal fields.

## Testing Guidelines

Name pytest files `test_*.py` and tests `test_<behavior>`. Run focused cases with
`.venv/bin/python -m pytest tests/contracts/`. IP sockets are disabled; Unix sockets
support asyncio. Use synthetic fixtures and scripted responses. Cover meaningful
boundary failures and update requirement traceability; no numeric coverage threshold
is configured. Schema checks must not be presented as runtime acceptance evidence.

## Commit & Pull Request Guidelines

History uses short descriptive subjects, without a formal prefix convention. Write
concise action-oriented subjects. PRs should explain behavior, relevant requirement
IDs, validation results, and limitations; link issues when applicable.

## Security & Configuration

Never import `vulnerability_labs/solve.py`: it launches a browser at import time.
Keep existing labs independent. Store credentials outside committed files and prompts;
use opaque references. Local `config/deployment.toml` and generated `artifacts/` are
ignored. Keep expected flags in evaluator-only fixtures, outside model inputs.
