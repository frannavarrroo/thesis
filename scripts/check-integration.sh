#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
task_python="${CTF_HARNESS_PYTHON:-.venv/bin/python}"
"$task_python" - <<'PY'
from pathlib import Path
from playwright.sync_api import sync_playwright
with sync_playwright() as playwright:
    expected = Path(playwright.chromium.executable_path)
    if not expected.is_file():
        raise SystemExit('Locked Chromium is missing. Run: python -m playwright install chromium')
PY
"$task_python" -m pytest -m integration tests/integration "$@"
