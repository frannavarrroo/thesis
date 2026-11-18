"""Private stdlib-only preflight worker, launched as an isolated Python script."""

import json
import re
import sys


def main() -> None:
    pattern = json.load(sys.stdin)
    try:
        compiled = re.compile(pattern)
        result = "regex_matches_empty" if compiled.search("") is not None else "ok"
    except (re.error, OverflowError, RecursionError):
        result = "regex_invalid"
    print(result)


if __name__ == "__main__":
    main()
