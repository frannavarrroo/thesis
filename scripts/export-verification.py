#!/usr/bin/env python3
"""Export requirement-to-test traceability from a pytest JUnit XML file."""

import argparse
import json
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from ctf_harness.report_writer import ensure_private_directory, write_private_text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--junit", action="append", type=Path)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/verification/verification-results.json"),
    )
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    junit_files = args.junit or []
    with tempfile.TemporaryDirectory() as directory:
        if not junit_files:
            junit_files = [Path(directory) / "junit.xml"]
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "--junitxml",
                    str(junit_files[0]),
                    "-m",
                    "",
                    "-q",
                ],
                cwd=root,
                check=False,
            )
            if result.returncode != 0:
                return result.returncode
        cases: dict[str, list[dict[str, str]]] = {}
        seen: set[tuple[str, str]] = set()
        for junit in junit_files:
            for testcase in ET.parse(junit).getroot().iter("testcase"):
                class_name = testcase.attrib.get("classname", "")
                file_name = testcase.attrib.get("file", "") or (
                    class_name.replace(".", "/") + ".py" if class_name else ""
                )
                name = testcase.attrib.get("name", "")
                identity = (file_name, name)
                if identity in seen:
                    continue
                seen.add(identity)
                failed = testcase.find("failure") is not None or testcase.find("error") is not None
                cases.setdefault(file_name, []).append(
                    {
                        "name": name,
                        "status": "failed" if failed else "passed",
                    }
                )
    mapping = json.loads((root / "evaluations/v1/verification-map.json").read_text())[
        "requirements"
    ]
    exported: dict[str, dict[str, object]] = {}
    for requirement, sources in mapping.items():
        matched: list[dict[str, str]] = []
        evidence: list[dict[str, object]] = []
        for source in sources:
            source_path = root / source
            if source_path.suffix == ".py":
                source_cases = cases.get(source, [])
                matched.extend({"file": source, **case} for case in source_cases)
                evidence.append(
                    {
                        "path": source,
                        "status": (
                            "failed"
                            if any(case["status"] == "failed" for case in source_cases)
                            else "passed"
                            if source_cases
                            else "pending"
                        ),
                    }
                )
                continue
            if not source_path.is_file():
                evidence.append({"path": source, "status": "pending"})
                continue
            try:
                data = json.loads(source_path.read_text())
            except (OSError, json.JSONDecodeError):
                evidence.append({"path": source, "status": "failed"})
                continue
            complete = bool(
                isinstance(data, dict)
                and data.get("scheduled")
                and data.get("scheduled") == data.get("recorded")
            )
            evidence.append(
                {
                    "path": source,
                    "status": "passed" if complete else "failed",
                }
            )
        statuses = {str(item["status"]) for item in evidence}
        status = (
            "failed"
            if "failed" in statuses
            else "pending"
            if "pending" in statuses or not evidence
            else "passed"
        )
        exported[requirement] = {
            "status": status,
            "tests": matched,
            "evidence": evidence,
        }
    args.output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    ensure_private_directory(args.output.parent, Path("."))
    write_private_text(args.output, json.dumps(exported, indent=2) + "\n")
    return 0 if all(item["status"] == "passed" for item in exported.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
