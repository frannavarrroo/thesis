"""Exercise OS boundaries independently of Playwright route handlers."""

import socket
import subprocess
from pathlib import Path

import pytest

from ctf_harness.transports.isolation import browser_command

pytestmark = [pytest.mark.integration, pytest.mark.enable_socket]


def test_worker_environment_and_os_boundary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "private-fixture"
    marker.write_text("synthetic")
    monkeypatch.setenv("SC02_PROVIDER_FIXTURE", "synthetic")
    command = browser_command()
    command[-1] = """
import os
import socket
import sys
assert 'SC02_PROVIDER_FIXTURE' not in os.environ
assert not os.path.exists(sys.argv[1])
assert not os.path.exists('/bin/sh')
try:
    socket.create_connection(('127.0.0.1', int(sys.argv[2])), timeout=1)
except OSError:
    pass
else:
    raise AssertionError('host listener reachable')
"""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        # Standalone provider-route double. Only the parent can send this marker.
        endpoint = ("127.0.0.1", listener.getsockname()[1])
        with socket.create_connection(endpoint, timeout=2) as provider:
            provider.sendall(b"synthetic-provider-credential")
            accepted, _ = listener.accept()
            with accepted:
                assert accepted.recv(128) == b"synthetic-provider-credential"
        result = subprocess.run(
            [*command, str(marker), str(listener.getsockname()[1])],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    assert result.returncode == 0, result.stderr
