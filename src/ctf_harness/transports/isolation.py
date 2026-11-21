"""Fail-closed Linux launcher for the Playwright worker."""

import importlib.util
import json
import os
import sys
from pathlib import Path


def browser_command() -> list[str]:
    launcher = "/usr/bin/bwrap"
    spec = importlib.util.find_spec("playwright")
    if not Path(launcher).is_file() or spec is None or spec.origin is None:
        raise RuntimeError("browser_isolation_unavailable")

    package = Path(spec.origin).resolve().parent
    cache = Path(
        os.environ.get("PLAYWRIGHT_BROWSERS_PATH") or Path.home() / ".cache/ms-playwright"
    ).resolve()
    metadata = package / "driver/package/browsers.json"
    revisions = json.loads(metadata.read_text())["browsers"]
    worker = Path(__file__).with_name("_browser_worker.py").resolve()
    executable = Path(sys.executable).resolve()
    stdlib = Path(os.__file__).resolve().parent
    command = [
        launcher,
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--setenv",
        "PATH",
        "/runtime",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "PLAYWRIGHT_BROWSERS_PATH",
        "/browsers",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--chdir",
        "/tmp",
        "--ro-bind",
        str(executable),
        "/runtime/python",
        "--ro-bind",
        str(stdlib),
        f"/runtime/lib/python{sys.version_info.major}.{sys.version_info.minor}",
        "--ro-bind",
        str(package),
        "/packages/playwright",
        "--ro-bind",
        str(worker),
        "/worker.py",
    ]
    for dependency in ("greenlet",):
        location = importlib.util.find_spec(dependency)
        if location is None or location.origin is None:
            raise RuntimeError("browser_isolation_unavailable")
        directory = Path(location.origin).resolve().parent
        command.extend(("--ro-bind", str(directory), f"/packages/{dependency}"))
    typing_extensions = importlib.util.find_spec("typing_extensions")
    if typing_extensions is None or typing_extensions.origin is None:
        raise RuntimeError("browser_isolation_unavailable")
    command.extend(
        (
            "--ro-bind",
            typing_extensions.origin,
            "/packages/typing_extensions.py",
        )
    )
    for name in ("/lib", "/lib64", "/usr/lib", "/usr/lib64"):
        if Path(name).is_dir():
            command.extend(("--ro-bind", name, name))
    for name in ("/etc/ld.so.cache", "/usr/share/fonts", "/etc/fonts"):
        if Path(name).exists():
            command.extend(("--ro-bind", name, name))
    for entry in revisions:
        if entry["name"] in {"chromium", "chromium-headless-shell", "ffmpeg"}:
            name = f"{entry['name'].replace('-', '_')}-{entry['revision']}"
            if (cache / name).is_dir():
                command.extend(("--ro-bind", str(cache / name), f"/browsers/{name}"))
    return [
        *command,
        "--",
        "/runtime/python",
        "-I",
        "-S",
        "-u",
        "-c",
        "import sys; sys.path.insert(0, '/packages'); "
        "import runpy; runpy.run_path('/worker.py', run_name='__main__')",
    ]
