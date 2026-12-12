"""Noninteractive run interface and local configuration inspection."""

import argparse
import asyncio
import sys
import tomllib
from collections.abc import Sequence
from uuid import uuid4

from pydantic import ValidationError

from ctf_harness import __version__
from ctf_harness.config import configuration_path, inspect_configuration
from ctf_harness.contracts.enums import TerminationReason
from ctf_harness.contracts.run import RunInputs
from ctf_harness.preflight import PreflightError, preflight_run
from ctf_harness.runtime import MockRunExecutor, RunExecutor
from ctf_harness.streaming import (
    ChatStreamRenderer,
    PlannerUIStreamRenderer,
    RunStreamEvent,
    write_json_line,
)


def main(argv: Sequence[str] | None = None, *, executor: RunExecutor | None = None) -> int:
    parser = argparse.ArgumentParser(description="CTF harness", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("check-config", help="validate local schemas/references; never probe a lab")
    run = commands.add_parser(
        "run", help="start a noninteractive run (mock runtime)", allow_abbrev=False
    )
    run.add_argument("--target-url", required=True)
    run.add_argument("--max-iterations", required=True, type=int)
    run.add_argument("--flag-regex", required=True)
    run.add_argument(
        "--debug-stream",
        action="store_true",
        help="write human-readable node and model events to stderr",
    )
    run.add_argument(
        "--debug-stream-format",
        choices=("chat", "jsonl"),
        help="debug stream format; defaults to chat with --debug-stream",
    )
    args = parser.parse_args(argv)
    if args.command == "run" and args.debug_stream_format and not args.debug_stream:
        parser.error("--debug-stream-format requires --debug-stream")
    try:
        inputs = (
            RunInputs(
                target_url=args.target_url,
                max_iterations=args.max_iterations,
                flag_regex=args.flag_regex,
            )
            if args.command == "run"
            else None
        )
        deployment_path = configuration_path()
        result = inspect_configuration(deployment_path)
        state = preflight_run(uuid4().hex, inputs, result) if inputs is not None else None
    except PreflightError as error:
        print(f"Input validation error: {error}", file=sys.stderr)
        return 2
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
    if state is not None:
        planner_ui = PlannerUIStreamRenderer()
        planner_ui.start()
        try:
            selected = executor
            if selected is None:
                from ctf_harness.live_runtime import LiveRunExecutor

                selected = (
                    LiveRunExecutor(
                        inspection=result,
                        deployment_file=deployment_path,
                    )
                    if result.live_execution_available
                    else MockRunExecutor()
                )
            if args.debug_stream:
                debug_sink = (
                    ChatStreamRenderer()
                    if args.debug_stream_format in {None, "chat"}
                    else write_json_line
                )

                def event_sink(event: RunStreamEvent) -> None:
                    planner_ui(event)
                    debug_sink(event)

            else:
                event_sink = planner_ui
            outcome = asyncio.run(selected.execute(state, event_sink=event_sink))
        except Exception:
            # Adapter exceptions can contain secrets. Never echo their text.
            planner_ui.finish("executor_failed")
            print("Execution error: executor_failed", file=sys.stderr)
            return 1
        if outcome.report_persistence_failed:
            print(
                "Report persistence error: report_persistence_failed",
                file=sys.stderr,
            )
        print(outcome.model_dump_json(), file=sys.stderr)
        planner_ui.finish(outcome.termination_reason.value, outcome.diagnostic_code)
        return (
            1
            if outcome.report_persistence_failed
            or outcome.evidence_storage_failed
            or outcome.termination_reason
            in {
                TerminationReason.FATAL_ERROR,
                TerminationReason.INVALID_OUTPUT,
                TerminationReason.POLICY_VIOLATION,
            }
            else 0
        )
    print(result.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
