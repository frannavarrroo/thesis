"""Isolated stdlib regex worker for one retained evidence match operation."""

import json
import re
import sys


def main() -> None:
    request = json.load(sys.stdin)
    try:
        compiled = re.compile(request["pattern"])
        match = next(
            (item for item in compiled.finditer(request["text"]) if item.end() > item.start()),
            None,
        )
    except (re.error, OverflowError, RecursionError):
        print(json.dumps({"error": "regex_invalid"}))
        raise SystemExit(1) from None
    result = (
        None
        if match is None
        else {
            "start": match.start(),
            "end": match.end(),
            "text": match.group(0),
        }
    )
    print(json.dumps({"match": result}, ensure_ascii=True))


if __name__ == "__main__":
    main()
