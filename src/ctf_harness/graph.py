"""Sequential AR-01 graph for injected offline adapters with canonical ST-08 actions."""

import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Literal, TypedDict, cast

from langchain_core.runnables import RunnableLambda
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import JsonValue, TypeAdapter, ValidationError

from ctf_harness.capture import CaptureCollector
from ctf_harness.config import Limits
from ctf_harness.contracts.enums import (
    RunStatus,
    TaskStatus,
    TerminationReason,
    VulnerabilityClass,
    Worker,
)
from ctf_harness.contracts.evidence import ExecutionEvent, MessageRecord, RequestAttempt
from ctf_harness.contracts.model import ModelUsage, ReasoningEffort
from ctf_harness.contracts.run import NONTERMINAL_TASKS, RunState, validate_transition
from ctf_harness.contracts.tasks import (
    PlannerDecision,
    PlanTask,
    TaskExhausted,
    TaskRecord,
    ToolResult,
    WorkerPreparation,
    WorkerResult,
)
from ctf_harness.fingerprints import fingerprint_action, fingerprint_context
from ctf_harness.grounding import observations_for
from ctf_harness.ports import (
    EvidenceStore,
    FlagMatcher,
    ModelPort,
    ModelProviderError,
    ModelRequest,
    RequestLimitError,
    RunDeadlineError,
    ToolExecution,
    ToolPort,
    ToolTimeoutError,
)
from ctf_harness.prompts import (
    PromptContextOverflow,
    build_planner_messages,
    build_worker_messages,
)
from ctf_harness.rejected_output import RejectedOutputArtifact, check_json, save_rejected_output
from ctf_harness.report_writer import LocalRunReportWriter, ReportWriter
from ctf_harness.reporting import build_run_report
from ctf_harness.retry_policy import evaluate_retry
from ctf_harness.reviewed_assessment import reviewed_findings_for
from ctf_harness.runtime import RunOutcome
from ctf_harness.runtime_versions import installed_runtime_versions
from ctf_harness.scope import PolicyViolation, safe_url
from ctf_harness.streaming import RunStreamEventType, RunStreamSink, make_run_stream_event
from ctf_harness.supervisor import OperationExpired, SupervisionError, Supervisor
from ctf_harness.template_policy import (
    authorize_action,
    authorize_task_proposal,
    template_supports_worker,
)

_planner = TypeAdapter(cast(type[PlanTask | TaskExhausted], PlannerDecision))
Stage = Literal["planner", "worker_prepare", "tool", "worker_interpret", "report"]


class _GraphState(TypedDict):
    snapshot: RunState
    next_stage: Stage
    signal: TerminationReason | None
    exhausted: bool
    outcome: RunOutcome | None


type _NodeHandler = Callable[[_GraphState], Awaitable[_GraphState]]


def _commit(state: RunState, **updates: object) -> RunState:
    updated = RunState.model_validate(state.model_dump() | updates)
    validate_transition(state, updated)
    return updated


def _event(state: RunState, kind: str, **details: JsonValue) -> RunState:
    event = ExecutionEvent(
        event_id=f"event-{len(state.execution_events) + 1}",
        timestamp=datetime.now(UTC),
        kind=kind,
        iteration=state.iterations_used,
        task_id=state.active_task_id,
        details=details,
    )
    return _commit(state, execution_events=(*state.execution_events, event))


def _active(state: RunState) -> TaskRecord:
    return next(task for task in state.tasks if task.task_id == state.active_task_id)


def _normalize_interpretation_data(state: RunState, task: TaskRecord, data: object) -> object:
    if not isinstance(data, dict):
        return data
    spans = data.get("observation_spans")
    if not isinstance(spans, list):
        return data
    metadata = {item.evidence_id: item for item in state.evidence_index}
    textual_ids = [
        evidence_id
        for evidence_id in (task.tool_result.evidence_ids if task.tool_result else ())
        if evidence_id in metadata
        and metadata[evidence_id].task_id == task.task_id
        and metadata[evidence_id].kind in {"response_body", "dom_text"}
    ]
    if len(textual_ids) != 1:
        return data
    normalized: list[object] = []
    for span in spans:
        if isinstance(span, dict) and "evidence_id" not in span:
            normalized.append({**span, "evidence_id": textual_ids[0]})
        else:
            normalized.append(span)
    return {**data, "observation_spans": normalized}


def _task_update(
    state: RunState, *, snapshot_updates: dict[str, object] | None = None, **updates: object
) -> RunState:
    task = _active(state)
    replacement = TaskRecord.model_validate(task.model_dump() | updates)
    snapshot_updates = {} if snapshot_updates is None else dict(snapshot_updates)
    if replacement.status not in NONTERMINAL_TASKS:
        snapshot_updates["active_task_id"] = None
    if replacement.status == TaskStatus.COMPLETED:
        snapshot_updates["last_worker_result"] = replacement.assessment
    return _commit(
        state,
        **snapshot_updates,
        tasks=tuple(replacement if item.task_id == task.task_id else item for item in state.tasks),
    )


class GraphRunExecutor:
    """Run the real graph with explicitly injected offline model/tool implementations.

    Callers must complete IN-02 preflight first. This executor supplies no network
    containment, live adapter, or full report implementation.
    Resource ownership transfers for each invocation: tool.close() is called once.
    """

    def __init__(
        self,
        *,
        planner: ModelPort,
        http_worker: ModelPort,
        browser_worker: ModelPort,
        tool: ToolPort,
        evidence_store: EvidenceStore | None = None,
        flag_matcher: FlagMatcher | None = None,
        execution_mode: Literal["mock", "live"] = "mock",
        report_writer: ReportWriter | None = None,
    ) -> None:
        self._planner = planner
        self._workers = {Worker.HTTP: http_worker, Worker.BROWSER: browser_worker}
        self._tool = tool
        self._store = evidence_store
        self._matcher = flag_matcher
        self._execution_mode = execution_mode
        if report_writer is None and execution_mode == "live" and evidence_store is not None:
            report_writer = LocalRunReportWriter(evidence_store)
        self._report_writer = report_writer
        self._running = False
        self._broken = False

    async def execute(
        self, state: RunState, *, event_sink: RunStreamSink | None = None
    ) -> RunOutcome:
        _, outcome = await self._run(state, event_sink=event_sink)
        return outcome

    async def run(self, state: RunState, *, event_sink: RunStreamSink | None = None) -> RunState:
        finished, _ = await self._run(state, event_sink=event_sink)
        return finished

    async def _run(
        self, state: RunState, *, event_sink: RunStreamSink | None
    ) -> tuple[RunState, RunOutcome]:
        state = RunState.model_validate(state.model_dump())
        if state != RunState(run_id=state.run_id, config=state.config):
            raise ValueError("graph requires fresh initialized state")
        state = _commit(state, runtime_versions=installed_runtime_versions())
        if self._matcher is not None:
            state = _commit(state, regex_metadata=self._matcher.metadata)
        if self._broken:
            raise SupervisionError("executor_unusable")
        if self._running:
            raise ValueError("graph executor is already running")
        self._running = True
        controller = _Controller(
            self._planner,
            self._workers,
            self._tool,
            self._store,
            self._matcher,
            self._report_writer,
            state.config.deployment.limits,
            self._execution_mode,
            event_sink,
        )
        try:
            return await controller.run(state)
        except SupervisionError:
            self._broken = True
            raise
        finally:
            try:
                await controller.close()
            except SupervisionError:
                self._broken = True
                raise
            finally:
                self._running = False


class _Controller:
    def __init__(
        self,
        planner: ModelPort,
        workers: dict[Worker, ModelPort],
        tool: ToolPort,
        store: EvidenceStore | None,
        matcher: FlagMatcher | None,
        report_writer: ReportWriter | None,
        limits: Limits,
        execution_mode: Literal["mock", "live"],
        event_sink: RunStreamSink | None,
    ) -> None:
        self.execution_mode = execution_mode
        self.planner = planner
        self.workers = workers
        self.tool = tool
        self.store = store
        self.matcher = matcher
        self.report_writer = report_writer
        self.closed = False
        self.supervisor = Supervisor(limits, tool, matcher)
        self.stream_sink = event_sink
        self.stream_sequence = 0

    def emit(
        self,
        event_type: RunStreamEventType,
        node: str,
        state: RunState,
        *,
        payload: dict[str, JsonValue],
        invocation_id: str | None = None,
    ) -> None:
        if self.stream_sink is None:
            return
        self.stream_sequence += 1
        event = make_run_stream_event(
            sequence=self.stream_sequence,
            event_type=event_type,
            run_id=state.run_id,
            node=node,
            iteration=state.iterations_used,
            invocation_id=invocation_id,
            payload=payload,
        )
        try:
            self.stream_sink(event)
        except Exception:
            # Debug output is non-authoritative and must never affect the run.
            self.stream_sink = None

    @staticmethod
    def _active_task_summary(state: RunState) -> JsonValue:
        task = next(
            (item for item in state.tasks if item.task_id == state.active_task_id),
            None,
        )
        if task is None:
            return None
        return cast(
            JsonValue,
            {
                "task_id": task.task_id,
                "status": task.status.value,
                "objective": task.objective,
                "worker": task.proposal.worker.value,
                "vulnerability_class": task.proposal.vulnerability_class.value,
                "template_id": task.proposal.template_id,
                "template_revision": task.proposal.template_revision,
                "inputs": task.proposal.inputs,
                "tool_specification": (
                    task.tool_specification.model_dump(mode="json")
                    if task.tool_specification is not None
                    else None
                ),
                "tool_result": (
                    task.tool_result.model_dump(mode="json")
                    if task.tool_result is not None
                    else None
                ),
                "assessment": (
                    task.assessment.model_dump(mode="json") if task.assessment is not None else None
                ),
                "error_code": task.error_code,
                "interruption_reason": task.interruption_reason,
            },
        )

    def _node_summary(self, data: _GraphState) -> dict[str, JsonValue]:
        state = data["snapshot"]
        return {
            "phase": state.phase.value,
            "objective": state.objective,
            "active_task_id": state.active_task_id,
            "active_task": self._active_task_summary(state),
            "iterations_used": state.iterations_used,
            "requests_started": state.requests_started,
            "evidence_ids": [item.evidence_id for item in state.evidence_index],
            "flag_count": len(state.flag_matches),
            "termination_reason": (
                state.termination_reason.value if state.termination_reason is not None else None
            ),
            "next_stage": data["next_stage"],
            "signal": data["signal"].value if data["signal"] is not None else None,
            "exhausted": data["exhausted"],
            "has_outcome": data["outcome"] is not None,
        }

    def _traced(self, node: str, handler: _NodeHandler) -> _NodeHandler:
        async def traced(data: _GraphState) -> _GraphState:
            state = data["snapshot"]
            self.emit(
                "node_start",
                node,
                state,
                payload=self._node_summary(data),
            )
            try:
                result = await handler(data)
            except Exception as error:
                self.emit(
                    "node_error",
                    node,
                    state,
                    payload={
                        "code": "node_exception",
                        "exception_type": type(error).__name__,
                    },
                )
                raise
            self.emit(
                "node_end",
                node,
                result["snapshot"],
                payload=self._node_summary(result),
            )
            return result

        return traced

    async def close(self) -> None:
        if not self.closed:
            self.closed = True
            await self.supervisor.close()

    async def run(self, state: RunState) -> tuple[RunState, RunOutcome]:
        state = _event(state, "run_started")
        graph = StateGraph(_GraphState)
        graph.add_node("guard", RunnableLambda(self._traced("guard", self.guard)))
        graph.add_node("planner", RunnableLambda(self._traced("planner", self.plan)))
        graph.add_node(
            "worker_prepare", RunnableLambda(self._traced("worker_prepare", self.prepare))
        )
        graph.add_node("tool", RunnableLambda(self._traced("tool", self.execute_tool)))
        graph.add_node(
            "worker_interpret",
            RunnableLambda(self._traced("worker_interpret", self.interpret)),
        )
        graph.add_node("report", RunnableLambda(self._traced("report", self.report)))
        graph.add_edge(START, "guard")
        graph.add_conditional_edges(
            "guard",
            self.route,
            {
                "planner": "planner",
                "worker_prepare": "worker_prepare",
                "tool": "tool",
                "worker_interpret": "worker_interpret",
                "report": "report",
            },
        )
        for node in ("planner", "worker_prepare", "tool", "worker_interpret"):
            graph.add_edge(node, "guard")
        graph.add_edge("report", END)
        initial: _GraphState = {
            "snapshot": state,
            "next_stage": "planner",
            "signal": None,
            "exhausted": False,
            "outcome": None,
        }
        # Offline runs must not inherit ambient provider tracing or export prompt data.
        with tracing_context(enabled=False):
            result = await graph.compile().ainvoke(
                initial,
                {"recursion_limit": 2 * state.config.inputs.max_iterations + 4, "callbacks": []},
            )
        return (
            RunState.model_validate(result["snapshot"]),
            RunOutcome.model_validate(result["outcome"]),
        )

    async def route(self, data: _GraphState) -> Stage:
        selected = "report" if data["snapshot"].termination_reason else data["next_stage"]
        self.emit(
            "route",
            "route",
            data["snapshot"],
            payload={
                "requested": data["next_stage"],
                "selected": selected,
                "termination_reason": (
                    data["snapshot"].termination_reason.value
                    if data["snapshot"].termination_reason is not None
                    else None
                ),
            },
        )
        return selected

    async def guard(self, data: _GraphState) -> _GraphState:
        state = _event(data["snapshot"], "guard", next_stage=data["next_stage"])
        signals = {data["signal"]}
        if self.supervisor.expired:
            self.supervisor.abort()
            signals.add(TerminationReason.DEADLINE_EXCEEDED)
        if state.flag_matches:
            signals.add(TerminationReason.FLAG_FOUND)
        if state.requests_started >= state.config.deployment.limits.target_requests_per_run:
            signals.add(TerminationReason.REQUEST_LIMIT)
        if state.iterations_used >= state.config.inputs.max_iterations:
            signals.add(TerminationReason.ITERATION_LIMIT)
        if data["exhausted"]:
            signals.add(TerminationReason.TASK_EXHAUSTED)
        # Enum definition follows AR-05 precedence. Reasons become immutable once chosen.
        reason = state.termination_reason or next(
            (reason for reason in TerminationReason if reason in signals), None
        )
        if reason is not None:
            self.supervisor.abort()
            state = _commit(state, termination_reason=reason)
        return {**data, "snapshot": state}

    def start(self, data: _GraphState, stage: Stage) -> tuple[RunState, str]:
        state = data["snapshot"]
        if state.termination_reason or state.iterations_used >= state.config.inputs.max_iterations:
            raise RuntimeError("counted node started without guard approval")
        if self.supervisor.expired:
            self.supervisor.abort()
            raise OperationExpired("run_deadline", TerminationReason.DEADLINE_EXCEEDED)
        state = _commit(state, iterations_used=state.iterations_used + 1)
        invocation = f"invocation-{state.iterations_used}"
        return _event(state, "invocation_start", node=stage, invocation_id=invocation), invocation

    @staticmethod
    def end(data: _GraphState, state: RunState, stage: Stage, next_stage: Stage) -> _GraphState:
        return {
            **data,
            "snapshot": _event(state, "invocation_end", node=stage),
            "next_stage": next_stage,
        }

    @staticmethod
    def failure(
        data: _GraphState,
        state: RunState,
        stage: Stage,
        *,
        invalid: bool,
        expired: OperationExpired | None = None,
        failure_code: str | None = None,
    ) -> _GraphState:
        code = (
            expired.code
            if expired
            else "invalid_output"
            if invalid
            else failure_code or "adapter_failed"
        )
        state = _event(state, "error", node=stage, code=code)
        if state.active_task_id:
            state = _task_update(
                state,
                status=(
                    TaskStatus.INTERRUPTED
                    if expired and expired.reason == TerminationReason.DEADLINE_EXCEEDED
                    else TaskStatus.REJECTED
                    if invalid
                    else TaskStatus.FAILED
                ),
                error_code=code,
                interruption_reason=expired.reason.value
                if expired and expired.reason == TerminationReason.DEADLINE_EXCEEDED
                else None,
            )
        ended = _Controller.end(data, state, stage, stage)
        return {
            **ended,
            "signal": expired.reason
            if expired
            else TerminationReason.INVALID_OUTPUT
            if invalid
            else TerminationReason.FATAL_ERROR,
        }

    async def model(
        self, state: RunState, stage: Stage, invocation: str, model: ModelPort
    ) -> tuple[RunState, str]:
        planner = stage == "planner"
        schema = {
            "planner": "PlannerDecision",
            "worker_prepare": "WorkerPreparation",
            "worker_interpret": "WorkerResult",
        }[stage]
        channel: Literal["planner", "worker"] = "planner" if planner else "worker"
        if planner:
            messages = build_planner_messages(state, invocation)
        elif stage == "worker_prepare":
            messages = build_worker_messages(state, stage, invocation, self.store)
        elif stage == "worker_interpret":
            messages = build_worker_messages(state, stage, invocation, self.store)
        else:
            raise RuntimeError("model stage is not promptable")
        reasoning_effort: ReasoningEffort | None
        if planner:
            planner_effort = state.config.deployment.model.planner_reasoning_effort
            reasoning_effort = None if planner_effort == "none" else planner_effort
        else:
            worker_effort = state.config.deployment.model.worker_reasoning_effort
            reasoning_effort = None if worker_effort == "none" else worker_effort
        request = ModelRequest(
            invocation_id=invocation,
            messages=messages,
            output_schema_id=schema,
            reasoning_effort=reasoning_effort,
            timeout_seconds=state.config.deployment.limits.model_call_seconds,
            max_output_tokens=state.config.deployment.limits.model_output_tokens,
        )
        self.emit(
            "model_request",
            stage,
            state,
            invocation_id=invocation,
            payload={
                "schema_id": schema,
                "reasoning_effort": request.reasoning_effort,
                "timeout_seconds": request.timeout_seconds,
                "max_output_tokens": request.max_output_tokens,
                "messages": cast(
                    JsonValue,
                    [message.model_dump(mode="json") for message in request.messages],
                ),
            },
        )
        try:
            response = await self.supervisor.invoke(
                lambda: model.invoke(request.model_copy(deep=True)),
                state.config.deployment.limits.model_call_seconds,
                "model_timeout",
            )
        except ModelProviderError as error:
            self.emit(
                "model_error",
                stage,
                state,
                invocation_id=invocation,
                payload={"code": error.code},
            )
            raise
        except OperationExpired as error:
            self.emit(
                "model_error",
                stage,
                state,
                invocation_id=invocation,
                payload={"code": error.code},
            )
            raise
        except Exception as error:
            self.emit(
                "model_error",
                stage,
                state,
                invocation_id=invocation,
                payload={
                    "code": "adapter_failed",
                    "exception_type": type(error).__name__,
                },
            )
            raise
        self.emit(
            "model_response",
            stage,
            state,
            invocation_id=invocation,
            payload={
                "model_id": response.model_id,
                "content": response.content,
                "usage": response.usage,
            },
        )
        reply = MessageRecord(
            message_id=f"{invocation}-output",
            role="assistant",
            content=response.content,
            channel=channel,
            node=stage,
            task_id=state.active_task_id,
            invocation_id=invocation,
        )
        usage = response.usage
        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)
        total_tokens = usage.get("total_tokens", 0)
        if not isinstance(total_tokens, int):
            total_tokens = (input_tokens if isinstance(input_tokens, int) else 0) + (
                output_tokens if isinstance(output_tokens, int) else 0
            )
        model_usage = ModelUsage(
            invocation_id=invocation,
            task_id=state.active_task_id,
            node=stage,
            model_id=response.model_id,
            input_tokens=input_tokens if isinstance(input_tokens, int) else 0,
            output_tokens=output_tokens if isinstance(output_tokens, int) else 0,
            total_tokens=total_tokens if isinstance(total_tokens, int) else 0,
            metadata=usage,
        )
        return (
            _commit(
                state,
                messages=(*state.messages, *messages, reply),
                model_usage=(*state.model_usage, model_usage),
            ),
            response.content,
        )

    def reject_model_output(
        self, data: _GraphState, state: RunState, stage: Stage, invocation: str, output: str
    ) -> _GraphState:
        state = _commit(state, messages=state.messages[:-1])
        try:
            artifact = save_rejected_output(state, stage, invocation, output)
        except (OSError, ValueError):
            failed = self.failure(data, state, stage, invalid=True)
            failed["snapshot"] = _event(
                failed["snapshot"], "error", node=stage, code="rejected_output_storage_failed"
            )
            return failed
        state = _event(state, "rejected_output", **artifact.model_dump(mode="json"))
        return self.failure(data, state, stage, invalid=True)

    async def plan(self, data: _GraphState) -> _GraphState:
        try:
            state, invocation = self.start(data, "planner")
        except OperationExpired:
            return {**data, "signal": TerminationReason.DEADLINE_EXCEEDED}
        try:
            state, output = await self.model(state, "planner", invocation, self.planner)
        except SupervisionError:
            raise
        except PromptContextOverflow:
            return self.failure(
                data,
                state,
                "planner",
                invalid=False,
                failure_code="context_overflow",
            )
        except OperationExpired as error:
            return self.failure(data, state, "planner", invalid=False, expired=error)
        except ModelProviderError as error:
            return self.failure(data, state, "planner", invalid=False, failure_code=error.code)
        except Exception:
            return self.failure(data, state, "planner", invalid=False)
        try:
            check_json(output)
            decision = _planner.validate_json(output)
            if isinstance(decision, PlanTask):
                proposal = decision.task
                template = next(
                    (
                        item
                        for item in state.config.action_templates
                        if item.enabled
                        and (item.template_id, item.revision)
                        == (proposal.template_id, proposal.template_revision)
                    ),
                    None,
                )
                evidence_ids = {item.evidence_id for item in state.evidence_index}
                task_ids = {item.task_id for item in state.tasks}
                if (
                    state.active_task_id is not None
                    or template is None
                    or not template_supports_worker(template, proposal.worker)
                    or (
                        proposal.vulnerability_class != VulnerabilityClass.RECONNAISSANCE
                        and proposal.vulnerability_class
                        not in state.config.supported_vulnerability_classes
                    )
                    or not set(proposal.evidence_dependencies) <= evidence_ids
                    or not set(proposal.retry_evidence) <= evidence_ids
                    or (proposal.retry_of is None) != (proposal.retry_reason is None)
                    or (proposal.retry_of is not None and proposal.retry_of not in task_ids)
                ):
                    raise ValueError("unresolved planner references")
                authorize_task_proposal(template, proposal, state.config.ssrf)
        except ValueError:
            return self.reject_model_output(data, state, "planner", invocation, output)
        if isinstance(decision, TaskExhausted):
            ended = self.end(data, state, "planner", "planner")
            return {**ended, "exhausted": True}
        task = TaskRecord(
            task_id=f"task-{len(state.tasks) + 1}",
            creation_iteration=state.iterations_used,
            phase=decision.phase,
            objective=decision.objective,
            proposal=decision.task,
        )
        state = _event(
            state,
            "phase_transition",
            previous=state.phase.value,
            phase=decision.phase.value,
            objective=decision.objective,
            reason=decision.transition_reason,
        )
        state = _commit(
            state,
            phase=decision.phase,
            objective=decision.objective,
            active_task_id=task.task_id,
            tasks=(*state.tasks, task),
            last_worker_result=None,
        )
        return self.end(data, state, "planner", "worker_prepare")

    async def prepare(self, data: _GraphState) -> _GraphState:
        try:
            state, invocation = self.start(data, "worker_prepare")
        except OperationExpired:
            return {**data, "signal": TerminationReason.DEADLINE_EXCEEDED}
        task = _active(state)
        try:
            state, output = await self.model(
                state, "worker_prepare", invocation, self.workers[task.proposal.worker]
            )
        except SupervisionError:
            raise
        except PromptContextOverflow:
            return self.failure(
                data,
                state,
                "worker_prepare",
                invalid=False,
                failure_code="context_overflow",
            )
        except OperationExpired as error:
            return self.failure(data, state, "worker_prepare", invalid=False, expired=error)
        except ModelProviderError as error:
            return self.failure(
                data, state, "worker_prepare", invalid=False, failure_code=error.code
            )
        except Exception:
            return self.failure(data, state, "worker_prepare", invalid=False)
        try:
            check_json(output)
            prepared = WorkerPreparation.model_validate_json(output)
            expected = "http" if task.proposal.worker == Worker.HTTP else "browser"
            if prepared.task_id != task.task_id or prepared.tool.kind != expected:
                raise ValueError("mismatched preparation")
        except (ValidationError, ValueError):
            return self.reject_model_output(data, state, "worker_prepare", invocation, output)
        try:
            snapshot = self.tool.session_context(f"session:{state.run_id}")
            context = fingerprint_context(state, task, snapshot)
            context_version = state.context_version + int(
                context.digest != state.context_fingerprint
            )
            action = fingerprint_action(
                task,
                prepared.tool,
                state.config.target_origin,
                context_digest=context.digest,
                context_version=context_version,
            )
        except Exception:
            return self.failure(
                data,
                state,
                "worker_prepare",
                invalid=False,
                failure_code="fingerprint_failed",
            )
        context_evidence_ids = tuple(
            dict.fromkeys((*state.context_evidence_ids, *context.evidence_ids))
        )
        retry = evaluate_retry(
            state,
            task,
            action_identity_fingerprint=action.identity_digest,
            context_fingerprint=context.digest,
            context_evidence_ids=context_evidence_ids,
        )
        if not retry.allowed:
            reason = retry.reason or "duplicate_action"
            spec = prepared.tool
            method = spec.method if spec.kind == "http" else ""
            url = safe_url(spec.url) if spec.kind == "http" else state.config.target_origin
            state = _event(
                state,
                "policy_denial",
                method=method,
                url=url,
                source="deduplication",
                reason=reason,
                template_id=task.proposal.template_id,
                template_revision=task.proposal.template_revision,
                prior_task_id=retry.prior_task_id,
                action_identity_fingerprint=action.identity_digest,
                prior_action_identity_fingerprint=retry.prior_action_identity_fingerprint,
            )
            state = _task_update(
                state,
                status=TaskStatus.REJECTED,
                error_code=reason,
            )
            ended = self.end(data, state, "worker_prepare", "worker_prepare")
            return {**ended, "signal": TerminationReason.POLICY_VIOLATION}
        if context_version != state.context_version:
            previous_version = state.context_version
            state = _commit(
                state,
                context_version=context_version,
                context_fingerprint=context.digest,
                context_evidence_ids=context_evidence_ids,
            )
            state = _event(
                state,
                "context_advanced",
                previous_version=previous_version,
                version=context_version,
                fingerprint=context.digest,
                evidence_ids=list(context.evidence_ids),
            )
        elif context_evidence_ids != state.context_evidence_ids:
            state = _commit(state, context_evidence_ids=context_evidence_ids)
        state = _task_update(
            state,
            status=TaskStatus.PREPARED,
            tool_specification=prepared.tool,
            context_fingerprint=context.digest,
            action_fingerprint=action.digest,
            action_identity_fingerprint=action.identity_digest,
            context_version=context_version,
            context_evidence_ids=context.evidence_ids,
        )
        state = _event(
            state,
            "action_fingerprinted",
            context_version=context_version,
            context_fingerprint=context.digest,
            action_fingerprint=action.digest,
            action_identity_fingerprint=action.identity_digest,
            evidence_ids=list(context.evidence_ids),
        )
        if retry.prior_task_id is not None:
            state = _event(
                state,
                "retry_accepted",
                prior_task_id=retry.prior_task_id,
                action_identity_fingerprint=action.identity_digest,
                changed_evidence_ids=list(retry.changed_evidence_ids),
                context_version=context_version,
            )
        return self.end(data, state, "worker_prepare", "tool")

    async def execute_tool(self, data: _GraphState) -> _GraphState:
        try:
            state, invocation = self.start(data, "tool")
        except OperationExpired:
            return {**data, "signal": TerminationReason.DEADLINE_EXCEEDED}
        state = _task_update(state, status=TaskStatus.EXECUTING)
        task = _active(state)
        assert task.tool_specification is not None
        try:
            current_context = fingerprint_context(
                state,
                task,
                self.tool.session_context(f"session:{state.run_id}"),
            )
        except Exception:
            return self.failure(
                data,
                state,
                "tool",
                invalid=False,
                failure_code="context_unavailable",
            )
        if current_context.digest != task.context_fingerprint:
            return self.failure(
                data,
                state,
                "tool",
                invalid=False,
                failure_code="context_changed_before_dispatch",
            )
        execution = ToolExecution(
            task_id=task.task_id,
            invocation_id=invocation,
            session_context_id=f"session:{state.run_id}",
            specification=task.tool_specification,
            timeout_seconds=state.config.deployment.limits.tool_call_seconds,
        )
        collector = CaptureCollector(state, invocation, self.store, self.matcher, self.supervisor)
        signals: set[TerminationReason] = set()
        errors: list[str] = []
        result: ToolResult | None = None
        try:
            if self.execution_mode == "live" or getattr(
                self.tool, "requires_template_authorization", False
            ):
                proposal = task.proposal
                collector.template_identity = (proposal.template_id, proposal.template_revision)
                collector.template = next(
                    (
                        item
                        for item in state.config.action_templates
                        if item.enabled
                        and (item.template_id, item.revision) == collector.template_identity
                    ),
                    None,
                )
                spec = execution.specification
                try:
                    if collector.template is None:
                        raise PolicyViolation("template_not_enabled")
                    authorize_action(
                        collector.template,
                        spec,
                        state.config.target_origin,
                        vulnerability_class=task.proposal.vulnerability_class,
                        ssrf_policy=state.config.ssrf,
                    )
                except PolicyViolation as error:
                    collector.deny_request(
                        RequestAttempt(
                            request_id=f"{invocation}-action",
                            task_id=task.task_id,
                            invocation_id=invocation,
                            started_at=datetime.now(UTC),
                            method=spec.method if spec.kind == "http" else "",
                            url=spec.url if spec.kind == "http" else state.config.target_origin,
                            source="prepared_action",
                        ),
                        str(error),
                    )
            raw = await self.supervisor.invoke(
                lambda: self.tool.execute(execution.model_copy(deep=True), capture=collector),
                state.config.deployment.limits.tool_call_seconds,
                "tool_timeout",
            )
        except SupervisionError:
            raise
        except OperationExpired as error:
            signals.add(error.reason)
            errors.append(error.code)
        except PolicyViolation:
            signals.add(TerminationReason.POLICY_VIOLATION)
            errors.append("policy_violation")
        except ToolTimeoutError:
            signals.add(TerminationReason.FATAL_ERROR)
            errors.append("tool_timeout")
        except RunDeadlineError:
            signals.add(TerminationReason.DEADLINE_EXCEEDED)
            errors.append("run_deadline")
        except RequestLimitError:
            signals.add(TerminationReason.REQUEST_LIMIT)
            errors.append("request_limit")
        except Exception:
            signals.add(TerminationReason.FATAL_ERROR)
            errors.append("adapter_failed")
        else:
            try:
                result = ToolResult.model_validate(raw.model_dump())
                if result.task_id != task.task_id or result.invocation_id != invocation:
                    raise ValueError("mismatched tool result")
                captured_ids = tuple(item.metadata.evidence_id for item in collector.evidence)
                if not set(result.evidence_ids).issubset(captured_ids):
                    raise ValueError("uncaptured tool evidence")
                result = ToolResult.model_validate(
                    result.model_dump()
                    | {"evidence_ids": tuple(dict.fromkeys((*result.evidence_ids, *captured_ids)))}
                )
                if result.error_code:
                    signals.add(TerminationReason.FATAL_ERROR)
                    errors.append(result.error_code)
            except (ValueError, AttributeError):
                result = None
                signals.add(TerminationReason.INVALID_OUTPUT)
                errors.append("invalid_output")
        # Settlement runs for successful, partial-error, and interrupted tool invocations.
        await collector.settle(state)
        if collector.denials:
            signals.add(TerminationReason.POLICY_VIOLATION)
            for denial in collector.denials:
                state = _event(state, "policy_denial", **denial.model_dump(mode="json"))
        if collector.deadline_exceeded:
            signals.add(TerminationReason.DEADLINE_EXCEEDED)
        if collector.request_limit:
            signals.add(TerminationReason.REQUEST_LIMIT)
        state = _commit(
            state,
            request_records=(*state.request_records, *collector.requests),
            requests_started=state.requests_started + len(collector.requests),
            evidence_index=(*state.evidence_index, *(item.metadata for item in collector.evidence)),
            flag_matches=(*state.flag_matches, *collector.matches),
        )
        if collector.matches:
            existing_findings = {item.finding_id for item in state.findings}
            findings = tuple(
                item
                for item in reviewed_findings_for(state, task)
                if item.finding_id not in existing_findings
            )
            if findings:
                state = _commit(state, findings=(*state.findings, *findings))
        if collector.evidence_storage_failed:
            state = _event(state, "evidence_storage_failed", invocation_id=invocation)
        if collector.matching_incomplete:
            state = _event(state, "matching_incomplete", invocation_id=invocation)
        for request in collector.requests:
            state = _event(state, "request_started", request_id=request.request_id)
        for evidence in collector.evidence:
            state = _event(state, "evidence_committed", evidence_id=evidence.metadata.evidence_id)
            if evidence.metadata.kind == "network_event":
                state = _event(
                    state,
                    "session_context_change",
                    evidence_id=evidence.metadata.evidence_id,
                )
        if any(item.metadata.kind == "network_event" for item in collector.evidence):
            try:
                changed_context = fingerprint_context(
                    state,
                    task,
                    self.tool.session_context(f"session:{state.run_id}"),
                )
            except Exception:
                changed_context = None
            if changed_context is not None and changed_context.digest != state.context_fingerprint:
                previous_version = state.context_version
                context_version = previous_version + 1
                context_evidence_ids = tuple(
                    dict.fromkeys((*state.context_evidence_ids, *changed_context.evidence_ids))
                )
                state = _commit(
                    state,
                    context_version=context_version,
                    context_fingerprint=changed_context.digest,
                    context_evidence_ids=context_evidence_ids,
                )
                state = _event(
                    state,
                    "context_advanced",
                    previous_version=previous_version,
                    version=context_version,
                    fingerprint=changed_context.digest,
                    evidence_ids=list(changed_context.evidence_ids),
                )
        for match in collector.matches:
            state = _event(
                state, "flag_match", evidence_id=match.evidence_id, start=match.start, end=match.end
            )
        if result is not None:
            state = _task_update(state, tool_result=result)
        elif errors and "invalid_output" not in errors:
            # This is a controller-recorded partial tool result, never a worker assessment.
            state = _task_update(
                state,
                tool_result=ToolResult(
                    task_id=task.task_id,
                    invocation_id=invocation,
                    evidence_ids=tuple(item.metadata.evidence_id for item in collector.evidence),
                    error_code=errors[0],
                ),
            )
        if collector.errors:
            signals.add(TerminationReason.FATAL_ERROR)
            errors.extend(collector.errors)
        for code in errors:
            state = _event(state, "error", node="tool", code=code)
        if errors:
            state = _task_update(state, error_code=errors[-1])
        ended = self.end(data, state, "tool", "worker_interpret")
        return {
            **ended,
            "signal": next((reason for reason in TerminationReason if reason in signals), None),
        }

    async def interpret(self, data: _GraphState) -> _GraphState:
        try:
            state, invocation = self.start(data, "worker_interpret")
        except OperationExpired:
            return {**data, "signal": TerminationReason.DEADLINE_EXCEEDED}
        task = _active(state)
        try:
            state, output = await self.model(
                state, "worker_interpret", invocation, self.workers[task.proposal.worker]
            )
        except SupervisionError:
            raise
        except PromptContextOverflow:
            return self.failure(
                data,
                state,
                "worker_interpret",
                invalid=False,
                failure_code="context_overflow",
            )
        except OperationExpired as error:
            return self.failure(data, state, "worker_interpret", invalid=False, expired=error)
        except ModelProviderError as error:
            return self.failure(
                data, state, "worker_interpret", invalid=False, failure_code=error.code
            )
        except Exception:
            return self.failure(data, state, "worker_interpret", invalid=False)
        try:
            check_json(output)
            raw = json.loads(output)
            result = WorkerResult.model_validate(_normalize_interpretation_data(state, task, raw))
            committed_ids = set(task.tool_result.evidence_ids) if task.tool_result else set()
            if result.task_id != task.task_id or not set(result.evidence_ids) <= committed_ids:
                raise ValueError("mismatched interpretation")
            observations = observations_for(state, task, result, self.store)
        except (ValidationError, ValueError):
            return self.reject_model_output(data, state, "worker_interpret", invocation, output)
        state = _task_update(
            state,
            status=TaskStatus.COMPLETED,
            assessment=result,
            snapshot_updates={"observations": (*state.observations, *observations)},
        )
        return self.end(data, state, "worker_interpret", "planner")

    async def report(self, data: _GraphState) -> _GraphState:
        state = data["snapshot"]
        reason = state.termination_reason
        assert reason is not None
        if state.active_task_id:
            state = _task_update(
                state, status=TaskStatus.INTERRUPTED, interruption_reason=reason.value
            )
        # Close before local reporting. Cleanup failures cannot look like normal completion.
        try:
            await self.close()
        except SupervisionError:
            raise
        except Exception:
            state = _event(state, "error", node="cleanup", code="cleanup_failed")
            raise RuntimeError("cleanup_failed") from None
        state = _commit(state, status=RunStatus.REPORTING)
        state = _event(state, "report", termination_reason=reason.value)
        state = _commit(state, status=RunStatus.FINISHED)
        state = _event(state, "termination", termination_reason=reason.value)
        report = build_run_report(state, execution_mode=self.execution_mode)
        report_artifacts = None
        report_persistence_failed = False
        if self.report_writer is not None:
            try:
                report_artifacts = self.report_writer.write(state, report)
            except Exception:
                report_persistence_failed = True
                state = _event(
                    state,
                    "error",
                    node="report",
                    code="report_persistence_failed",
                )
        errors = [event for event in state.execution_events if event.kind == "error"]
        outcome = RunOutcome(
            run_id=state.run_id,
            inputs=state.config.inputs,
            lab_id=state.config.lab_id,
            termination_reason=reason,
            iterations_used=state.iterations_used,
            requests_started=state.requests_started,
            execution_mode=self.execution_mode,
            report=report,
            report_artifacts=report_artifacts,
            report_persistence_failed=report_persistence_failed,
            regex_metadata=state.regex_metadata,
            rejected_outputs=tuple(
                RejectedOutputArtifact.model_validate(event.details)
                for event in state.execution_events
                if event.kind == "rejected_output"
            ),
            evidence_storage_failed=any(
                event.kind == "evidence_storage_failed" for event in state.execution_events
            ),
            diagnostic_code=str(errors[-1].details["code"]) if errors else None,
            tasks=state.tasks,
            evidence_index=state.evidence_index,
            model_usage=state.model_usage,
            request_records=state.request_records,
            flag_matches=state.flag_matches,
            policy_denials=tuple(e for e in state.execution_events if e.kind == "policy_denial"),
        )
        return {**data, "snapshot": state, "outcome": outcome}
