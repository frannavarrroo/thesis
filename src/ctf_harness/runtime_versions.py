"""Read installed runtime versions without creating runtime resources."""

import platform
from importlib.metadata import PackageNotFoundError, version

from ctf_harness import __version__
from ctf_harness.contracts.runtime import RuntimeVersions


def _version(package: str) -> str:
    try:
        return version(package)
    except PackageNotFoundError:
        return "unavailable"


def installed_runtime_versions() -> RuntimeVersions:
    return RuntimeVersions(
        harness=__version__,
        python=platform.python_version(),
        langchain=_version("langchain"),
        langchain_openai=_version("langchain-openai"),
        langgraph=_version("langgraph"),
        openai=_version("openai"),
        playwright=_version("playwright"),
    )
