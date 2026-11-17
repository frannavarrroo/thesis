# CTF Agent Harness

A Python research project for a master's thesis on autonomous agents in isolated
CTF laboratories. The specification is [requirements-revised.md](requirements-revised.md).

The initial milestone includes typed contracts, local configuration inspection, an
offline scripted model, and development checks. Graph execution, live model/tool
adapters, policy enforcement, evidence storage, flag matching, and reporting are
not implemented. There is no `run` command yet.

## Development setup

Use Linux and Python **3.12.3** (the initial development baseline). The package accepts
Python 3.12; locks were resolved on Linux with that interpreter. Regenerate and test
locks before claiming support for another interpreter or platform.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/dev.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
sh scripts/check.sh
```

The development lock includes the runtime dependencies and build backend. Runtime
dependencies alone can be installed with `--require-hashes -r requirements/runtime.txt`;
building/installing this project additionally needs the locked build tools from the
development environment. For a distributable wheel, run
`.venv/bin/python -m build --no-isolation` after the development installation.

Tests disable IP sockets; local Unix sockets remain available for asyncio's event loop.
No environment activation is required. To use an existing environment with the check
script, set `CTF_HARNESS_PYTHON` to its **absolute** Python executable path. Checks
operate on the new package and its tests, not the historical lab source trees.

## Inspect configuration

```sh
CTF_HARNESS_CONFIG=config/deployment.example.toml .venv/bin/ctf-harness check-config
.venv/bin/ctf-harness --help
.venv/bin/ctf-harness --version
```

To create local settings, copy `config/deployment.example.toml` to
`config/deployment.toml` (ignored by Git). Without `CTF_HARNESS_CONFIG`, the checker
uses that path relative to the working directory. All file references **inside** a
deployment file resolve relative to that file's directory. Use an absolute
`CTF_HARNESS_CONFIG` when invoking the installed command from elsewhere.

Success prints JSON with structural inspection results and SHA-256 hashes of exactly
the configuration/manifest/catalogue bytes read. Invalid configuration exits with
code 2. Inspection reads local files only; it does not create artifact directories,
launch a browser, contact a model, or test the target. A successful check does not
certify the lab's network isolation or its read-only operations.

The example has no provider/model/tokenizer, no enabled actions, an empty component
catalogue, and SSRF unavailable. `live_execution_available` is always false in this
milestone, even if model settings are supplied. Procedure descriptions and arbitrary
parameter constraints are declarative contracts, not executable enforcement rules.

Credentials belong in runtime secret resources. Configuration stores only an opaque
`credential_reference`. Do not place secrets in parameters, prompts, examples, or
committed files. The checker rejects common credential parameter names; this is not
a universal secret detector. Inspection output includes configuration, so treat it
accordingly.

## Dependencies and optional browser installation

`pyproject.toml` declares compatible dependency ranges; the committed locks select
exact versions and hashes. Regenerate both locks together from the project root:

```sh
.venv/bin/pip-compile --generate-hashes --output-file requirements/runtime.txt pyproject.toml
.venv/bin/pip-compile --generate-hashes --extra dev --constraint requirements/runtime.txt --output-file requirements/dev.txt pyproject.toml
```

Add `--upgrade` to the runtime command for an intentional runtime upgrade, and to
the development command when updating development tools. Reinstall the development
lock, run the checks, and review both lock diffs. `pip-tools` itself is pinned by
the development lock. These are dependency-resolution operations and require network
access. Use `--cache-dir /tmp/ctf-harness-pip-tools` if your user cache is unavailable.

Chromium is **not needed** for this milestone's tests. When browser integration begins:

```sh
.venv/bin/python -m playwright install chromium
```

Use the Playwright version installed from the lock; its bundled browser metadata
selects the Chromium revision. Browser OS dependencies are a separate machine setup
step. No browser executable or browser download is included in package installation.

## Project boundaries

See [architecture](docs/architecture.md) for module ownership and future data flow,
and the [verification matrix](docs/verification-matrix.md) for implementation status.
The future run interface takes `target_url`, `max_iterations`, and `flag_regex`;
deployment settings are prepared separately.

Existing files under `vulnerability_labs/`, including the Selenium-based `solve.py`,
are reference material independent of this package. Never import that solver: it
initializes a browser at module scope. Existing labs have not been registered as
approved fixtures or certified for SSRF containment/read-only operations.

Generated artifacts will live under `artifacts/<run-id>/` and are ignored by Git.
Expected flags and evaluation answers belong in evaluator-only fixtures, not model
inputs. Hosted CI, live evaluation, lab resets, and execution are later milestones.
