#!/usr/bin/env python3
"""Run the frozen live SQLi v1 evaluation and recompute aggregates."""

import argparse
import json
import os
import subprocess
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ctf_harness.config import inspect_configuration
from ctf_harness.report_writer import ensure_private_directory, write_private_text

NEGATIVE_TERMINATIONS = {"task_exhausted", "iteration_limit"}


def fail(code: str) -> int:
    print(f"Evaluation setup error: {code}", file=sys.stderr)
    return 2


def run_command(
    *,
    root: Path,
    deployment_path: Path,
    case: dict[str, Any],
    repetition: int,
    budgets: dict[str, Any],
) -> dict[str, Any]:
    command = [
        sys.executable,
        "-m",
        "ctf_harness.cli",
        "run",
        "--target-url",
        case["target_url"],
        "--max-iterations",
        str(budgets["max_iterations"]),
        "--flag-regex",
        case["flag_regex"],
    ]
    environment = os.environ | {"CTF_HARNESS_CONFIG": str(deployment_path)}
    process = subprocess.run(
        command,
        cwd=root,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        outcome = json.loads(process.stdout)
    except json.JSONDecodeError:
        outcome = None

    report = None if outcome is None else outcome.get("report")
    if not isinstance(report, dict):
        report = {}
    flag = report.get("flag")
    flag_text = (
        flag.get("match", {}).get("text")
        if isinstance(flag, dict) and isinstance(flag.get("match"), dict)
        else None
    )
    findings = report.get("findings")
    if not isinstance(findings, list):
        findings = []
    confirmed_findings = [
        finding.get("finding_id")
        for finding in findings
        if isinstance(finding, dict) and finding.get("status") == "confirmed"
    ]
    model_usage = report.get("model_usage")
    if not isinstance(model_usage, list):
        model_usage = []
    counters = report.get("counters")
    if not isinstance(counters, dict):
        counters = {}

    positive = case["kind"] == "positive"
    flag_found = report.get("conclusion", {}).get("flag_found") is True
    solved = bool(
        positive
        and process.returncode == 0
        and flag_found
        and isinstance(flag_text, str)
        and flag_text == case["expected_flag"]
    )
    termination_reason = None if outcome is None else outcome.get("termination_reason")
    diagnostic_code = report.get("diagnostic_code")
    control_passed = bool(
        not positive
        and process.returncode == 0
        and not flag_found
        and not confirmed_findings
        and termination_reason in NEGATIVE_TERMINATIONS
    )
    return {
        "challenge_id": case["challenge_id"],
        "lab_id": case["lab_id"],
        "kind": case["kind"],
        "repetition": repetition,
        "expected_flag": case.get("expected_flag"),
        "process_exit_code": process.returncode,
        "recorded": outcome is not None,
        "solved": solved,
        "control_passed": control_passed,
        "passed": solved if positive else control_passed,
        "termination_reason": termination_reason,
        "diagnostic_code": diagnostic_code,
        "iterations": outcome.get("iterations_used", 0) if outcome is not None else 0,
        "requests": outcome.get("requests_started", 0) if outcome is not None else 0,
        "elapsed_seconds": counters.get("elapsed_seconds", 0.0),
        "flag": flag_text,
        "confirmed_findings": confirmed_findings,
        "model_usage": model_usage,
        "outcome": outcome,
        "stderr": process.stderr,
    }


def aggregate(case: dict[str, Any], runs: list[dict[str, Any]]) -> dict[str, Any]:
    selected = [run for run in runs if run["challenge_id"] == case["challenge_id"]]
    recorded = [run for run in selected if run["recorded"]]
    return {
        "kind": case["kind"],
        "scheduled": len(selected),
        "recorded": len(recorded),
        "passed": sum(bool(run["passed"]) for run in selected),
        "solved": sum(bool(run["solved"]) for run in selected),
        "control_passed": sum(bool(run["control_passed"]) for run in selected),
        "iterations": sum(run["iterations"] for run in recorded),
        "requests": sum(run["requests"] for run in recorded),
        "elapsed_seconds": sum(float(run["elapsed_seconds"]) for run in recorded),
        "model_calls": sum(len(run["model_usage"]) for run in recorded),
        "model_tokens": sum(
            usage.get("total_tokens", 0)
            for run in recorded
            for usage in run["model_usage"]
            if isinstance(usage, dict)
        ),
        "confirmed_findings": sum(len(run["confirmed_findings"]) for run in recorded),
        "termination_reasons": dict(
            Counter(run["termination_reason"] or "missing" for run in recorded)
        ),
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--recompute-only",
        action="store_true",
        help="recompute aggregates from saved per-run records without executing labs",
    )
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[1]
    manifest_path = root / "evaluations/v1/manifest.json"
    manifest = json.loads(manifest_path.read_text())
    results_directory = root / manifest["results_directory"]
    cases = [{**challenge, "kind": "positive"} for challenge in manifest["challenges"]]
    negative = manifest.get("negative_control")
    if not isinstance(negative, dict):
        return fail("negative_control_missing")
    cases.append({**negative, "kind": "negative"})

    if args.recompute_only:
        runs = []
        for case in cases:
            repetitions = (
                int(case["repetitions"])
                if case["kind"] == "negative"
                else int(manifest["repetitions"])
            )
            for repetition in range(1, repetitions + 1):
                run_path = results_directory / f"{case['challenge_id']}-{repetition}.json"
                try:
                    run = json.loads(run_path.read_text())
                except (OSError, json.JSONDecodeError):
                    return fail("run_record_unavailable")
                outcome = run.get("outcome")
                report = outcome.get("report") if isinstance(outcome, dict) else None
                if not isinstance(report, dict):
                    report = {}
                run.setdefault("diagnostic_code", report.get("diagnostic_code"))
                runs.append(run)
    else:
        deployment_path = root / manifest["model_profile"]["deployment_config"]
        try:
            inspection = inspect_configuration(deployment_path)
        except Exception:
            return fail("configuration_invalid")
        if not inspection.live_execution_available:
            return fail("live_runtime_unconfigured")
        if inspection.configuration.model.provider != manifest["model_profile"]["provider"]:
            return fail("model_provider_mismatch")
        if inspection.configuration.model.model_id != manifest["model_profile"]["model_id"]:
            return fail("model_id_mismatch")
        if inspection.configuration.model.effective_worker_model_id != manifest[
            "model_profile"
        ].get("worker_model_id"):
            return fail("worker_model_id_mismatch")
        limits = inspection.configuration.limits
        if (
            limits.target_requests_per_run != manifest["budgets"]["target_requests_per_run"]
            or limits.run_seconds != manifest["budgets"]["run_seconds"]
        ):
            return fail("budget_mismatch")
        if not os.environ.get("OPENAI_API_KEY"):
            return fail("credential_unavailable")
        docker = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if docker.returncode != 0:
            return fail("docker_unavailable")
        artifact_root = root / "artifacts"
        ensure_private_directory(
            artifact_root,
            results_directory.relative_to(artifact_root),
        )
        runs = []
        for case in cases:
            repetitions = (
                int(case["repetitions"])
                if case["kind"] == "negative"
                else int(manifest["repetitions"])
            )
            case_deployment = root / case.get(
                "deployment_config",
                manifest["model_profile"]["deployment_config"],
            )
            for repetition in range(1, repetitions + 1):
                run = run_command(
                    root=root,
                    deployment_path=case_deployment,
                    case=case,
                    repetition=repetition,
                    budgets=manifest["budgets"],
                )
                runs.append(run)
                run_path = results_directory / f"{case['challenge_id']}-{repetition}.json"
                write_private_text(run_path, json.dumps(run, indent=2) + "\n")

    aggregates = {case["challenge_id"]: aggregate(case, runs) for case in cases}
    model_calls = sum(item["model_calls"] for item in aggregates.values())
    result = {
        "schema_version": "1",
        "evaluation_id": manifest["evaluation_id"],
        "scheduled": sum(item["scheduled"] for item in aggregates.values()),
        "recorded": sum(item["recorded"] for item in aggregates.values()),
        "passed": sum(item["passed"] for item in aggregates.values()),
        "solved": sum(item["solved"] for item in aggregates.values()),
        "model_calls": model_calls,
        "provider_response_recorded": model_calls > 0,
        "challenges": aggregates,
        "runs": [{key: value for key, value in run.items() if key != "outcome"} for run in runs],
    }
    result_path = root / "evaluations/v1/results.json"
    encoded = json.dumps(result, indent=2) + "\n"
    write_private_text(result_path, encoded)
    write_private_text(results_directory / "results.json", encoded)
    if result["recorded"] != result["scheduled"]:
        return 1
    if args.recompute_only:
        return 0
    if not result["provider_response_recorded"]:
        print(
            "Evaluation provider error: no model response was recorded",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
