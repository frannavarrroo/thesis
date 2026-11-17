"""Local inspection command; no run engine is exposed in this milestone."""

import argparse
import sys
import tomllib
from collections.abc import Sequence

from pydantic import ValidationError

from ctf_harness import __version__
from ctf_harness.config import configuration_path, inspect_configuration


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CTF harness offline configuration tooling")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-config", help="validate local schemas/references; never probe a lab")
    parser.parse_args(argv)
    try:
        result = inspect_configuration(configuration_path())
    except (OSError, ValueError, ValidationError, tomllib.TOMLDecodeError) as error:
        # Pydantic input dumps can contain credential values; never echo rejected inputs.
        if isinstance(error, ValidationError):
            message = error.json(include_input=False, include_context=False, include_url=False)
        elif isinstance(error, tomllib.TOMLDecodeError):
            message = "invalid deployment TOML"
        else:
            message = str(error)
        print(f"Configuration error: {message}", file=sys.stderr)
        return 2
    print(result.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
