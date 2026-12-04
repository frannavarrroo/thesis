#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
task_python="${CTF_HARNESS_PYTHON:-.venv/bin/python}"
"$task_python" -m ruff check src tests scripts
"$task_python" -m ruff format --check src tests scripts
"$task_python" -m mypy
"$task_python" -m pytest
