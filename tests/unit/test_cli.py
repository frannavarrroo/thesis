import json
import subprocess
import sys
from pathlib import Path

import pytest

from ctf_harness.cli import main


def test_checker_outputs_inspection(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(["check-config"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["live_execution_available"] is False
    assert len(result["files"]) == 3


def test_invalid_configuration_is_non_success_without_secret_echo(
    deployment_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    deployment_file.write_text(
        deployment_file.read_text().replace("parameters = {}", 'parameters = {api_key="PRIVATE"}')
    )
    monkeypatch.setenv("CTF_HARNESS_CONFIG", str(deployment_file))
    assert main(["check-config"]) == 2
    captured = capsys.readouterr()
    assert "Configuration error" in captured.err
    assert "PRIVATE" not in captured.err + captured.out


@pytest.mark.parametrize("argument", ["--help", "--version"])
def test_metadata_commands(argument: str) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([argument])
    assert exit_info.value.code == 0


def test_no_run_command() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["run"])
    assert exit_info.value.code == 2


def test_installed_cli_from_another_directory(tmp_path: Path) -> None:
    command = Path(sys.executable).parent / "ctf-harness"
    result = subprocess.run(
        [str(command), "--version"], cwd=tmp_path, capture_output=True, text=True, check=True
    )
    assert result.stdout.strip() == "0.1.0"


def test_imports_do_not_start_runtime_resources() -> None:
    # A separate interpreter verifies import-time behavior with a tripwire before imports.
    script = """
import importlib
import pkgutil
import socket
import subprocess
def forbidden(*args, **kwargs):
    raise AssertionError("runtime operation during package import")
socket.socket.connect = forbidden
socket.create_connection = forbidden
subprocess.Popen = forbidden
import ctf_harness
for module in pkgutil.walk_packages(ctf_harness.__path__, ctf_harness.__name__ + "."):
    importlib.import_module(module.name)
assert "selenium" not in __import__("sys").modules
"""
    subprocess.run([sys.executable, "-c", script], check=True, capture_output=True, text=True)
