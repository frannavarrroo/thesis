#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
task_python="${CTF_HARNESS_PYTHON:-.venv/bin/python}"

if ! docker info >/dev/null 2>&1; then
    echo "Live v1 setup error: docker_unavailable" >&2
    exit 2
fi
if [ -z "${OPENAI_API_KEY:-}" ]; then
    echo "Live v1 setup error: credential_unavailable" >&2
    exit 2
fi

sh scripts/check.sh
verification_directory=artifacts/verification
mkdir -p "$verification_directory"
PLAYWRIGHT_BROWSERS_PATH="${PLAYWRIGHT_BROWSERS_PATH:-/tmp/ctf-harness-browsers}" \
    "$task_python" -m pytest -m "" --junitxml "$verification_directory/junit.xml" -q
if "$task_python" scripts/run-evaluation.py; then
    evaluation_status=0
else
    evaluation_status=1
fi
"$task_python" scripts/export-verification.py \
    --junit "$verification_directory/junit.xml"
exit "$evaluation_status"
