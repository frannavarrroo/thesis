# Architecture and ownership

The package implements data contracts, configuration inspection, input preflight,
and a sequential agent graph with offline or OpenAI-compatible models and scoped
HTTP/browser tools. The CLI selects an unavailable-runtime mock when model settings
are incomplete and a Docker-managed live executor when they are complete. The live
profile supports reviewed SQLi and SSRF probing; known-component exploitation remains
unsupported.

## Current modules

| Boundary | Responsibility |
| --- | --- |
| `contracts` | Typed serializable records, enums, and restricted node-output schemas. |
| `config` | Read deployment TOML and referenced JSON; validate schemas/references and hash bytes. |
| `ports` | Model/tool protocols, capture sink, evidence store, flag matcher, trusted interruption signals and validation protocols. |
| `testing` | Scripted model/tool and flag-matcher doubles; in-memory evidence store. |
| `cli` | Local metadata, configuration inspection, and three-input noninteractive run command. |
| `preflight` | IN-02 run entry validation with a bounded, isolated stdlib regex worker. |
| `graph` | Offline LangGraph executor, controller-owned routing, one-task lifecycle, capture commits and execution trace. |
| `prompts` | Bounded planner and worker projections with static trusted instructions and labeled untrusted data. |
| `capture` | Invocation-local dispatch gating, capture validation, persistence and grounded-match checks before guards. |
| `scope` / `transports` | Origin/method policy, owned HTTP streams and a controlled Playwright relay. |
| `supervisor` | Monotonic operation/run deadlines, shared request gate, immediate abort and bounded cancellation/cleanup. |
| `providers` | LangChain-backed OpenAI-compatible model adapter with opaque environment credentials. |
| `docker_lab` / `live_runtime` | Reviewed Compose lifecycle and config-driven live model/tool wiring. |
| `reviewed_assessment` | Deterministic reviewed-observable confirmation for SQLi and SSRF findings. |
| `streaming` | Versioned, non-authoritative JSONL debug events and CLI sink types. |
| `runtime` | Injectable async `RunExecutor`, terminal `RunOutcome`, report persistence, and explicit mock fallback. |

Pydantic records reject unknown fields and freeze attributes. Collections use tuples
where practical, but JSON input dictionaries remain mutable: these are not a sandbox
or an authorization boundary. The graph controller validates fresh snapshots
and accepts only stage-specific outputs; `model_copy(update=...)` is not validated authorization.
Schema acceptance establishes record shape, not whether evidence proves a claim.

## Live runtime modules

| Module boundary | Responsibility |
| --- | --- |
| Model provider | Separate planner and worker `OpenAICompatibleModel` instances always use Chat Completions with `ChatOpenAI.with_structured_output`, Pydantic schemas, stage-specific reasoning effort in the configured wire location, no retries, explicit timeouts/output limits, and runtime-only credentials. |
| Lab lifecycle | `DockerLabManager` validates the manifest-selected Compose file, resets with `down -v`, starts with `--wait`, and cleans up in a `finally` path. |
| Live graph | `LiveRunExecutor` binds the model to the planner/workers, one scoped tool, evidence store, and deterministic matcher. |
| Validation | Reviewed SQLi and SSRF observables confirm class-specific findings from grounded response evidence. |
| Reporting | Runtime versions, model usage, JSON/Markdown, and content-addressed evidence are persisted locally. |

Known-component execution remains deferred. The interface placeholder `MockRunExecutor`
returns a terminal `fatal_error` with `runtime_not_implemented`, explicit mock mode,
and zero model/target calls. It does not simulate a controller or successful solve.
The CLI validates input/configuration contracts and calls `preflight_run` before
invoking an executor once. Preflight initializes registered run state and validates
the regex before returning that state. No interactive input or retry occurs.
Executor exceptions return a sanitized local diagnostic and a non-success exit code.
The versioned `RunOutcome` remains the minimal ledger interface and now includes the
versioned in-memory RP-01 `RunReport`. Its status is always `finished`.
Regex preflight uses
Python `re` without extra flags in an isolated stdlib-only subprocess, passing
pattern text through JSON stdin. Compilation and `search("")` share the configured
`regex_seconds` worker budget, including startup. A match on the empty string is
rejected; zero-length matches requiring nonempty input are left for FL-01 filtering.
Timeout kills/reaps the worker and rejects the invocation, as do late completion,
invalid syntax, and worker failure. Diagnostics never include the pattern.
OS process creation cannot always be interrupted; creation/cleanup can delay the
return beyond the budget. Preflight does not match target response text.
The configured provider adapter selects a Pydantic output schema from the trusted
`output_schema_id`, sends that schema with `ChatOpenAI.with_structured_output` using
`function_calling` mode, and serializes a successful Pydantic result back to canonical
JSON text plus usage. Planner output uses an object envelope around its discriminated
union because provider tool schemas require a top-level object; the adapter unwraps the
envelope to preserve the existing flat planner wire shape. Schema-guided mode uses
`strict=False` because planner inputs and HTTP headers currently permit dynamic object
keys; local Pydantic parsing enforces the selected stage schema. If parsing fails, the
adapter returns the raw model content so the controller can retain and reject it as
`invalid_output`. Controller validation remains mandatory after provider parsing. The
planner request carries `planner_reasoning_effort` from deployment configuration and
worker requests carry `worker_reasoning_effort`. An effort of `none` omits the control
and preserves provider-default behavior. With `top_level` placement, nonzero effort
uses the standard Chat Completions `reasoning_effort` field. With
`qwen_chat_template` placement, it is sent through
`extra_body.chat_template_kwargs.reasoning_effort`; Qwen's `off` value explicitly
disables thinking. Planner and worker requests use their configured reasoning efforts
independently.
The planner uses `model_id`; both HTTP and Browser workers use `worker_model_id`, which
falls back to `model_id` when unset. Model usage records the actual model selected for
each invocation, and report versions record both configured IDs.
Worker prepare and interpret use strict-compatible wire schemas with every field
required, no defaults, and flat tool/evidence shapes. HTTP headers are represented as
name/value pairs in the wire schema and converted to the internal dictionary after the
provider returns Pydantic-validated output. These wire models are converted back to the
existing `WorkerPreparation` and `WorkerResult` domain records before graph validation.
Planner output remains schema-guided rather than strict because template inputs are
dynamic key/value maps.
The scripted double does not simulate a complete agent or enforce timeouts. Tools take
one typed HTTP request or one browser-action sequence and return evidence references.
Port methods do not themselves implement dispatch or policy.

## Offline graph ownership (AR-01)

`GraphRunExecutor.run` accepts only a fresh initialized state and returns terminal
state; `execute` projects that result into the existing minimal `RunOutcome`. Callers
must complete preflight first. A private per-invocation controller owns validated
snapshots, IDs, counters, task status, phase transitions, routing and execution events.
The executor rejects overlapping runs sharing its adapters. No controller handles
are serialized. Async conditional routing selects exactly one successor; there is
no fan-out, worker dispatch, model-controlled `Command`/`Send`, or automatic retry.

The graph is START → guard → planner → guard → worker_prepare → guard → tool →
guard → worker_interpret → guard → planner. Any guard can select report → END.
Planner exhaustion passes through its following guard. Workers receive fresh
stage-specific task data; interpretation includes the recorded tool result. Planner
input uses the bounded ST-04 projection described below. Worker inputs remain
the bounded ST-06 projection described below. Inputs are copied before passing to
adapters.

The controller checks worker/tool kind, task IDs and tool invocation IDs. Every reviewed
lab advertises SQLi and SSRF as candidate classes, but a proposal must use a template
that permits the declared class. SSRF proposals additionally require a template-declared
destination field and an exact value from the inspected allowlist. Rejected
outputs select `invalid_output`; adapter exceptions and tool error results select
`fatal_error`. Guards select available signals in AR-05 order, including the iteration
budget before task exhaustion, and preserve the chosen reason. Request counts and
flag captures come from the commit path below; trusted timeout signals are
supported. Async deadlines and dispatch reservations are supervised. Unsupported
vulnerability classes and forbidden SSRF destinations are rejected before dispatch.
The graph
recursion limit is derived from the iteration budget with room for guards/report.

Tasks progress from planned through prepared/executing to completed; report closes
remaining tasks as rejected, failed or interrupted and clears the active task.
A tool-stage stop always leaves its unassessed task interrupted with the selected
reason; pre-tool and interpretation failures retain their earlier status behavior.
Local report/termination events occur once, outside the iteration budget, after
closing the tool. Cleanup is attempted exactly once even if execution fails; a
cleanup exception propagates as a sanitized failure, without claiming completion.
`ScriptedTool` performs no target traffic and does not capture evidence. Graph
outcomes identify mock or live execution, and ambient tracing/callbacks are disabled.
The live graph enforces action templates before dispatch. Full isolation for
unregistered capabilities remains outside the reviewed fixture boundary.

## Debug event streaming

`GraphRunExecutor.run` and `execute` accept an optional keyword-only
`event_sink`. When present, node wrappers emit `node_start` and `node_end` events
with a bounded state summary, routing emits a `route` event, and model stages emit
complete `model_request` and `model_response` events. Failed nodes emit
`node_error` with only a stable code and exception type. Provider failures use
`model_error` and the existing sanitized provider codes.

Node summaries contain phase/objective, active-task details, prepared tool
specification, tool result, assessment, counters, evidence IDs, flag count,
routing signal, and termination state. They exclude the complete configuration and
serialized conversation. Model request events include the schema, effective reasoning
effort, and all bounded system/user messages; model response events include complete
content and usage metadata.

The CLI streams planner reasoning plus a compact phase/objective/task summary to
stdout as the run UI. `--debug-stream` additionally renders full node/model events
to stderr as a chat-style transcript and flushes each block. Full debug model
messages appear as `SYSTEM`, `USER`, and `ASSISTANT` blocks; guards and routes are
condensed, while tools use request/result blocks. ANSI colors are used only on a TTY
and are disabled by `NO_COLOR`. `--debug-stream-format jsonl` preserves compact
one-event-per-line output. The final outcome JSON is a compact line on stderr.
Interactive stdout displays a looping working animation between planner messages and
ends with a human-readable exit reason; redirected stdout omits the animation.
`check-config` still writes its inspection JSON to stdout. The sinks are
observational: exceptions while writing disable further events but do not alter
execution, reporting, or exit status. Events are not stored in `RunState` or report
artifacts and no provider-token streaming is claimed.

Prepared tasks commit canonical ST-08 context and action fingerprints. Planned tasks
carry no canonical fingerprints. ST-09 deduplication and controlled retries use those
identities. RP-02 report files/Markdown are implemented for live runs; persistent
rejected-output artifacts remain deferred.

## Capture commits (AR-06)

`ToolPort.execute(execution, *, capture)` receives an invocation-local capture sink
outside serialized state. `dispatch_request(record, dispatch_callback)` reserves a
run-wide budget unit and records the start before awaiting the trusted async dispatch
callback. Each redirect/subrequest must enter this gate independently.
`append_evidence` accepts bytes plus metadata. The collector validates ownership,
run-local ID uniqueness, byte length and content hash, persists bytes, and retains
accepted items independently of the tool result. Capture validation/store failures
are latched, even if the adapter catches the exception. The sink is sealed when the
tool settles; later callbacks cannot change committed state.

On normal return, error result, or exception, the controller settles the collector.
Eligible retained response bodies and DOM text are passed in capture order to the
injected trusted matcher, with the configured pattern and regex budget. Returned
matches are ordered by character offset and validated against stored decoded text,
with nonempty spans and exact text. Matching failure retains earlier valid matches.
This grounds supplied matches but does not implement a regex engine. Matching is
awaitable and supervised with its own deadline plus the run deadline. Flag text preserves whitespace. Network records and nontext bodies are not
searched. Evidence encoding is used when supplied, otherwise UTF-8, with replacement
of invalid bytes; complete live decoding/capture behavior remains deferred.

Accepted requests, evidence metadata and matches commit before the tool's following
guard, with explicit execution events. `requests_started` increases once per accepted
request record. The dispatch gate reserves before starting a callback, rejects
excess starts, and shares counts across tool calls. The guard recognizes exhaustion. `ToolTimeoutError` selects fatal error, `RunDeadlineError` selects
run deadline, and `RequestLimitError` selects request exhaustion. These signals come
from trusted adapters/doubles after settlement; independent real timers also produce
these conditions through the supervisor.
Flag matches outrank these errors according to AR-05.

An exception may produce a controller-recorded partial `ToolResult` containing
accepted evidence IDs and its error code. This is not a worker assessment. Invalid
returned IDs never erase captures and select invalid output. If interpretation is
skipped, report closes the task as interrupted, preserves captures and errors, and
records the selected interruption reason. The minimal outcome includes task,
evidence, request and match ledgers. Bytes remain in the injected `EvidenceStore`;
`InMemoryEvidenceStore` is an offline, run-scoped double. Live graph execution
exports evidence and renders JSON/Markdown through RP-02. `ScriptedFlagMatcher` only
returns configured matches; its tests do not establish regex-engine acceptance.

## Async supervision (AR-07)

A `Supervisor` is created when the executor accepts initialized state. One monotonic
absolute run deadline covers graph execution and capture settlement. Operation
budgets independently cap planner/worker models, tools and the async matcher.
Guards and counted-start checks also reject run expiry. Reporting/cleanup after a
selected stop use a separate, shared cancellation-grace deadline. A selected reason
is immutable during cleanup, including when the run deadline passes after selection.

Supervised work runs as an asyncio task raced with the effective deadline using
bounded `asyncio.wait` calls. Timeout immediately closes the run-wide dispatch gate,
calls synchronous `ToolPort.abort()` and `FlagMatcher.abort()`, then cancels the
active task. Abort is independent of coroutine cancellation. A stalled task must
settle after abort before a guard/report can proceed. Cancellation gets at most
half the remaining grace; cleanup and report entry share what remains. Normal
termination also aborts transport in the selecting guard, before report entry.
Async `close()` is attempted once with a bounded wait and cancellation; it must
release remaining handles on cancellation. Abort and settlement failures are
sanitized execution errors and poison the executor against reuse. No completion
outcome is emitted for a broken abort/settlement contract.

Target dispatch requires `capture.dispatch_request`. Validation and budget
reservation occur without a scheduling point before invoking the callback. Each
redirect or concurrent browser subrequest requires a fresh unique request record;
all tools share the same budget. Over-budget callbacks are never invoked. Accepted
requests may finish within their deadlines; the tool must settle before its guard.
The counter represents admitted starts at the trusted dispatch boundary. This gate also applies origin/method checks. The scoped transports enter it for
each redirect and browser relay request. The live graph also enforces SC-04 rules.

AR-06 commits accepted captures and completed matches after real cancellation.
No matching starts once shutdown begins; interrupted matching records
`matching_incomplete`, while earlier grounded matches retain their precedence.
FL-01 matching runs in an isolated Python `re` subprocess per eligible evidence item,
with startup and I/O inside `regex_seconds`. Zero-length matches are skipped, and the
first nonempty match in evidence commit order is retained. Engine/version/flags are
recorded in run state. IN-02's separate subprocess preflight stays unchanged. All
adapters, controller callbacks and local stores must be nonblocking;
CPU-bound or abort-resistant code requires process isolation. Asyncio timers do not
provide a hard real-time bound against blocking code or scheduler delays. A violating
pending task can still prevent event-loop shutdown, even though target abort is
independent. Offline tests release such deliberate violations after asserting failure.

## Scope enforcement and live transports (SC-01)

A `RequestAttempt` can represent prohibited methods/schemes before admission.
The capture gate validates it against immutable `RunConfiguration.target_origin`
before reserving a request unit. Admitted requests become existing GET/POST
`RequestRecord` entries. Policy denials retain sanitized URL, method, source, owner
IDs and reason. They latch across adapter exceptions, abort dispatch, and commit as
`policy_denial` events before the guard selects `policy_violation`. Minimal outcomes
retain these events. The CLI selects live mode only from a complete local model
configuration; injected graph execution can also select it explicitly for fixtures.

`ScopedHTTPTransport` owns asyncio streams and parses HTTP/1.1 with h11. It generates
origin-form request targets and authority/framing headers, requires TLS verification,
ignores proxy environment variables, and implements no automatic retries. Redirects
are explicit and individually scoped/budgeted. Only GET/POST are admitted, with
POST-to-GET semantics for 301/302/303 and preservation for 307/308. Body capture retains
configured prefixes, hashes and truncation metadata, including partial responses.
Abort disables dispatch and aborts owned streams; no live handle enters serialized state.

`ScopedBrowserTransport` owns one persistent Linux worker process group and one
browser context for the run. Its bounded JSON-lines IPC carries execute/shutdown
commands, browser request attempts and parent-relayed responses. Context routing is
installed once and fulfills every routed HTTP request through `ScopedHTTPTransport`;
it never continues an original browser HTTP request directly. Context settings block
service workers/download acceptance, WebSocket routing blocks upstream connections,
and navigation/API hooks audit blocked feature attempts. Each task creates pages in
the persistent context and closes all pages before completion. Run end closes the
context/browser and reaps the worker. Abort kills the worker process group and parent
streams independently of coroutine cancellation.

The relay explicitly follows every server redirect before fulfilling the final
response at the original browser URL. It deliberately does not preserve native final
URL, relative-base resolution, or browser redirect metadata. Other local
blank-document bootstrap is internal, not a dispatched target request. The browser
worker runs under Bubblewrap with private user, network, PID and mount
namespaces, a cleared environment, read-only runtime mounts and private scratch.
The parent relay retains the scoped sockets. The OpenAI-compatible adapter uses a
separate provider transport, while reviewed SQLi fixture traffic uses only the scoped
tool. Provider-specific token accounting remains approximate because compatible
endpoints may omit usage. This component does not certify arbitrary read-only actions
outside the reviewed templates.

Offline tests retain their socket restrictions. Explicit marked integration tests
use loopback servers, an ephemeral TLS CA and the exact installed Playwright Chromium
revision; missing browsers fail setup. Real fixture counters verify each listed
request source, redirects and prohibited features. Browser and HTTP teardown and
policy-denial reporting are checked as runtime evidence, separately from schema tests.

## Intended full runtime flow

```text
deployment + manifest + catalogue → validated configuration and content hashes
three run inputs → preflight (initial state + bounded regex validation) → executor
controller → planner → worker prepare → tool → worker interpret → planner
                   guards before/after every counted invocation
any selected stop condition → deterministic report → resource cleanup/END
```

The final implementation must quiesce target traffic before reporting; the diagram's
end cleanup also releases non-network resources. Guards do not consume iterations.
Flag matching and evidence capture commit before the following guard. The framework
recursion limit is separate from the explicitly defined node-start counter.

## State and trust

- `RunInputs` contains only the three run inputs. `RunConfiguration` associates them
  with the inspected deployment, origin, lab revision, selected action templates,
  and file hashes. A shared origin selects one lab by exact target-path matching;
  ambiguous, unmatched, or duplicate shared-origin paths are rejected.
- `RunState` holds the fields from the revised requirements, with zero counters,
  empty ledgers, and explicit null initial control fields. `initial_state` matches
  the target to a registered origin and, for shared origins, one lab by target path.
  It does not compile regexes or start execution. Execution callers must use
  `preflight_run`, which revalidates inputs and completes bounded regex checking
  before returning initialized state.
- Planner outputs propose a task or exhaustion. Prepare outputs contain exactly one
  discriminated tool specification; interpret outputs contain an assessment.
  None exposes protected counter, configuration, or evidence-index fields.
- Evidence capture and the deterministic controller will be trusted writers.
  Model/page content stays untrusted even when it resembles instructions or JSON.
- Browser clients, HTTP sessions/cookie jars, secret values, locks, and cancellation
  resources stay outside serialized state. Opaque references connect runtime
  resources to task context without exposing credentials to prompts.

The graph enforces its own one-task lifecycle, legal routing, iteration budget,
deduplication, evidence grounding, and real regex matching. Schema validation alone
does not establish those properties; their dedicated deterministic paths do.

Worker compatibility is derived from the selected enabled template. HTTPWorker is
supported by templates with request rules; BrowserWorker is supported only by templates
with a nonempty reviewed browser sequence. The controller rejects incompatible planner
proposals before worker preparation. Browser recon templates are distinct from HTTP
exploitation templates, so changing exploit inputs cannot silently reuse a fixed browser
sequence.

Action templates may include reviewed external asset rules pairing a normalized origin
with one passive source: stylesheet, image, or font. The capture layer repeats this
template-specific check after the transport's broader connection allowlist check.
External assets require browser-generated GET requests; active sources and HTTPWorker
requests cannot use the exception. They count toward the request budget, but external
asset response bodies are not captured as evidence or searched for flags. Reviewed
font resources remain `font` resources even when their response carries
`Content-Disposition: attachment`; that header does not turn them into accepted browser
downloads.

## Manifest semantics

A lab manifest identifies a stable internal ID, a class-neutral agent label, revision,
origin, network, permitted actions, SSRF probe policy, reset/initial-state procedures,
and vulnerability validation definitions.
A validation **procedure** defines preconditions, permitted actions, and decision
rules. An **observable** specifies the measurable evidence expected by that procedure.
Component catalogue entries reference validation procedures in registered labs.

The inspector resolves those references and detects duplicate IDs/origins. It does
not execute prose procedures, interpret arbitrary parameter constraints, or assess
advisories. `SSRFPolicy.available` permits reviewed SSRF probes; it does not assert
that the target is vulnerable. Lab5's runtime health gate verifies the fixed DNS and
target egress behavior before the target becomes healthy.

File hashes identify exact local inputs; Git revisions provide change history.
Neither mechanism alone establishes that the laboratory matches its description.
The synthetic example is documentation, contains no enabled actions, and cannot
authorize requests in this milestone. Expected flags are evaluator-only data.

## Action-template authorization (SC-04)

The live graph pins the inspected lab’s templates in run configuration. It requires
an enabled template with the task’s exact ID and revision before calling a tool.
Request rules use exact paths and methods. Each listed query or form field is
required once and must equal one of its listed values. A reviewed rule may instead
name an arbitrary query or form parameter whose value is bounded and rejected when
it contains control separators. A rule with no parameter declarations allows no
parameters. Browser actions must match the approved step sequence exactly. Any
redirect or browser subrequest must match a request rule in the same template.

Enabled templates require typed `request_rules` and an allowed vulnerability-class set.
Class-neutral SQLi/SSRF probe templates share the reviewed input surface. The graph
applies exact destination checks only for SSRF proposals and permits SQL payloads in
the same field for SQLi proposals. Use `browser_sequence` for browser authorization.
Legacy `parameter_constraints` and `browser_steps` remain descriptive.
Only URL-encoded form bodies are accepted. The gate validates the prepared action
and checks each effective request before reservation. Denials retain the template
identity and earlier captures. Low-level transport fixtures exercise the separate
SC-01 boundary directly. SC-05 covers review and verification of side effects.

## Read-only template review (SC-05)

Before enabling a template, review the registered fixture’s endpoint behavior,
browser steps, and every allowed parameter value. Exclude persistent writes,
destructive queries, executable uploads, and command execution. Record the lab
ID and revision, template ID and revision, review reference, and declared
incidental effects in the lab manifest’s `template_reviews` list. Supported
effects are `lab_logs`, `session_creation`, `authentication_cookies`, and
`request_counters`. An empty list declares no incidental effects.

Use `ActionTemplate.review_digest()` to obtain `template_sha256` after reviewing
the validated template. The digest covers the complete template record except
the enable switch. Inspection rejects enabled templates with missing or stale
reviews. Re-review when the lab behavior or template changes, and update the
record only after verifying the revised fixture. The digest identifies what was
reviewed. The review reference identifies the reviewer’s evidence.

The synthetic integration fixture starts from a new SQLite database, application
file, and service configuration. It compares file names, content hashes, and
permission modes after execution. The database hash covers its records and
schema. The GET and form POST use the same read-only lookup and declare only
request counters. The excluded write endpoint must receive zero requests.
Harness evidence and reports are outside the protected fixture directory.

## Passive component assessment (SC-06)

`assess_component` consumes the inspected catalogue and retained evidence for a
run. It resolves the entry within the registered lab, verifies the evidence bytes
against their recorded hash, and checks the supplied span for a complete
`component-name/version` line. This first version supports exact catalogue version
strings. A matching line yields a suspected finding with the catalogue advisory
reference. The origin is recorded as the affected location because the evidence
metadata does not identify a specific endpoint. This helper returns a finding to
its caller for review and has no dispatch interface. Confirmation and live fixture
acceptance remain open.

## Failure reporting and restart (AR-08)

Tool failures settle accepted captures before the AR-05 guard and end the run
without retrying the tool or starting interpretation. An evidence persistence
failure marks the outcome with `evidence_storage_failed` and gives the CLI exit
code 1, even when an already grounded flag wins termination precedence.

The graph runs without a checkpointer or recovery queue. Each invocation starts
with a new run ID and fresh counters. The HTTP transport only follows redirects
explicitly and never retries a failed request. A process killed during a request
emits no terminal outcome. A later invocation has no prior in-flight request to
resume. An independent plan may still choose the same operation under ST-09.

## Rejected model output (AR-03)

The controller validates stage schemas and run-local references before accepting a
model decision. It rejects duplicate JSON keys, unresolved planner evidence or
retry references, and interpretation evidence outside the current tool result.
The rejection path removes the raw response from message history and preserves it
in a private file within the configured artifact directory. Relative directories
resolve from the deployment file. Terminal outcomes expose artifact metadata in
`rejected_outputs`, including the stage, invocation ID, relative filename, hash,
and byte count. These files can contain arbitrary model text. They are diagnostic
material outside the target evidence index and flag matcher.

A rejected response ends the run with `invalid_output`. If the local write fails,
the outcome reports `rejected_output_storage_failed` without an artifact reference.
The CLI exits unsuccessfully in both cases.

## Run state invariants (ST-01)

`RunState` validates ledger IDs, run-local references, request counts, and the
relationship between the active-task pointer and task status. Reporting and
finished snapshots require a termination reason and closed tasks. The graph also
validates each transition against the previous snapshot, including task lifecycle,
immutable run identity and configuration, and monotonic counters.

Task closure clears the active pointer in the same commit. Successful
interpretation commits the assessment and last worker result together. Model
stage schemas restrict field ownership. Snapshot validation checks reference
integrity within the run, while catalogue resolution and evidence sufficiency
have their own validation boundaries.

## Evidence-grounded observations (ST-03)

A worker interpretation can propose `observation_spans` from its committed tool
result. The controller verifies capture ownership, stored bytes, encoding, and
offsets before generating observation text from those spans. It commits the
observations and task assessment together. The assessment explanation stays
separate from the observation ledger.

The passive observable helper checks complete retained text against the exact
expectation and evidence kind in the inspected lab. Reviewed SQLi and SSRF confirmation
also checks that the grounded match came from a task using a template listed by the
validation procedure and creates a class-specific append-only confirmed finding. This
is limited to fixed observables supplied by the evaluator-side manifest; it is not a
general vulnerability oracle.

## Planner prompt projection and budgeting (ST-04/ST-05)

`project_planner_prompt` builds a fresh typed view for each planner invocation.
Trusted context contains only the registered origin, neutral lab label, fixed method
and read-only policy, exact SSRF destinations, operational template fields, immutable
limits, current counters, phase, and objective. Internal class-bearing lab IDs,
descriptions, review references, observables, and expected flags are excluded. The
planner selects only enabled templates from the projection and must choose the worker
compatible with the selected template. It receives the user-supplied flag regex as a
controller-owned success condition; expected flags remain evaluator-only. A
successful reconnaissance task is explicitly not run completion.
The static planner instructions use Markdown sections for role, workers and
capabilities, policy and templates, reasoning, read-only and non-destructive
payloads, strategy and adaptation, actionability and retries, output shape, and hard
rules. The target's vulnerability class is explicitly undisclosed, so the planner must
differentiate the SQL injection and SSRF hypotheses through evidence. The prompt does
not prescribe SQL injection techniques; the planner must derive its own strategy from
the current evidence and templates. Guidance is limited to the current one-task
reviewed-template architecture; it does not assume arbitrary script execution,
component exploitation, FIG facts, multi-intent output, or a local SQL
syntax-validation tool.
Untrusted data contains any active task/result, the latest
worker result, a catalogue of prior action fingerprints and outcomes, evidence-linked
observations/hypotheses/findings, and planner conversation.

The system message is static. The user message is one JSON envelope with explicit
`trusted_context` and `untrusted_data` fields. Target text and model-originated task
values therefore cannot enter trusted instructions. Only the last six planner-channel
messages are included, in insertion order; worker-channel history is excluded.
Evidence bytes, artifact locations, request/event ledgers, and the complete run
configuration are not part of the projection.

Planner task and exhaustion outputs require a nonblank free-form `reasoning` string.
The static prompt asks for continuous prose covering current state, blockers, strategy
selection, designed template inputs, and adaptation to the last worker assessment and
corresponding observation. The rationale is explanatory only and cannot authorize a
task or alter protected state. Accepted reasoning remains part of the recorded planner
messages and debug model response; it is not copied into `TaskRecord`, counters,
policy, evidence, findings, or the deterministic report. Missing or whitespace-only
reasoning is invalid model output and causes no task creation or tool dispatch.

The canonical role/content JSON is measured with `utf8-byte-ceiling-v1`, which counts
one UTF-8 byte as one conservative token. The projection fits the configured
`model_input_tokens` in priority order: trusted control/policy plus the active
task/result, the newest history messages, then merged memory ordered by newest
creation iteration and ID. Prior actions are memory. Memory is trimmed before
history; whole items are dropped oldest-first and omission counts are recorded.

If the mandatory projection cannot fit, the planner records `context_overflow`,
terminates as `fatal_error`, and does not call the model.

## Worker prompt projection (ST-06)

Worker prepare and interpret calls each receive exactly one static system message and
one user projection, with no planner or worker conversation history. Trusted context
contains the assigned worker, origin/lab scope, complete requested target URL,
`session:{run_id}` identifier, origin and read-only policy, template permission, full
limits, and remaining iteration/request counts. A matching enabled manifest template
includes its definition; otherwise the permission record remains explicit with
`permitted: false`.

Untrusted data contains only a minimal active-task view and observations linked to the
task's evidence dependencies, ordered newest-first by creation iteration and ID.
Interpretation additionally contains the recorded tool result plus bounded decoded
response/DOM excerpts from that task's evidence. Evidence prefixes are trimmed to fit
the same byte ceiling and marked when shortened or omitted. Each excerpt also reports
full and displayed character counts plus a bounded deterministic HTML outline of
titles, headings, forms, inputs, and links with exact character offsets. The worker
is instructed to treat the outline as a hint rather than an allowlist and to inspect
the retained text when relevant values are absent from the outline. Database,
schema, table, and column names discovered in tool output must be copied into
observation spans; they are not generic boilerplate. Workers group adjacent names
into a contiguous result span when possible instead of stopping at a result count.
The interpretation explanation explicitly reports input-reflection status and whether
table and column names were found, including `none` when absent. Reflection checks
compare the submitted task inputs and prepared URL/form body against current evidence
and distinguish exact, encoded, mutated, absent, unobserved, and not-applicable cases.
The structured result also includes an evidence basis. A positive assessment is valid
only for rendered result data, a materially changed state, a relevant error, or
metadata; reflection-only and no-change results are rejected as invalid positive
assessments before commit. Prior-action memory preserves the accepted basis so later
planner calls can distinguish reflected input from objective evidence.
Interpretation may cite only evidence listed in the current task's tool result.
Dependency-linked prior observations are comparison context: they cannot be repeated in
`evidence_ids` or `observation_spans`, and comparisons must be described in the
`explanation` field instead.
Preparation omits all tool-result and evidence fields. If mandatory worker data
cannot fit, the graph records `context_overflow`, terminates as `fatal_error`, and
makes no worker model call. The prepare contract requires every task input to be
serialized into the
template's query or form location, including empty values such as `q=`. The
interpretation contract requests no observation spans unless a nonempty
`0 <= start < end` excerpt is supported; a supplied zero-length span is treated as
no observation rather than invalidating the task. If a nonempty span omits
`evidence_id` and the current task has exactly one textual evidence item, the
controller binds the span to that item; ambiguous spans remain invalid.

## Shared run sessions (ST-07)

`RunCookieJar` is a runtime-only store keyed by `session:{run_id}`. HTTP responses
retain every `Set-Cookie` header separately and update the jar after each redirect
hop. Direct HTTP requests receive matching cookies immediately; an explicit task
Cookie header wins by name while distinct runtime cookies are appended.

The persistent browser context is synchronized before each browser command and after
completion. Parent-relayed browser responses also update the context before the page
receives the response. This supports browser login followed by HTTP authentication
and HTTP login followed by browser authentication without placing cookie values in
`RunState` or model prompts. Any `Cookie` header supplied as an HTTP task input is
treated as task data, not as the runtime session secret.

Close tears down the browser context/process, HTTP streams, and jar. Abort clears the
jar and kills the owned worker process group. The worker prompt exposes only the
opaque session identifier.

## Canonical fingerprints (ST-08)

Worker preparation commits both fingerprints with the prepared tool specification.
Canonical JSON sorts object keys recursively, preserves array order and exact string
bytes, and uses the normalized target origin. HTTP actions cover template/version,
method, endpoint, headers, body bytes, task input values, and derived query/form input
locations. Browser actions cover template/version, ordered step types, navigation
endpoints, selectors, and exact values.

The material context fingerprint covers the opaque session ID, session-cookie digest
and monotonic material version, plus dependency evidence metadata and session-change
evidence. Cookie changes produce sanitized `network_event` artifacts containing names,
digest, and version but never values. The controller advances its run context version
before preparing an action when the canonical context changes; time alone does not.
Dispatch rechecks the live session snapshot against the prepared context fingerprint.

## Deduplication and controlled retries (ST-09)

Each prepared action also has a context-independent identity. Once an action has
been dispatched, a later matching identity is denied unless its proposal references
that prior attempt and cites newly added evidence. New evidence means evidence in the
current material context that was absent from the referenced attempt; free-text
justifications do not qualify.

Retry metadata identifies an exact repeat of the same canonical action. If a
proposal changes any payload or input, it is a new action and must leave retry fields
empty. Referencing an existing dispatched task whose action identity differs is
denied as `retry_action_mismatch`; an unresolved or undispatched target remains
`retry_target_invalid`. Denials include current and prior action identity digests,
without exposing payload contents.

The prior task must have dispatched the same identity, cannot itself be a retry, and
may be retried only once. Retry chains are rejected and do not reset the allowance.
Denied attempts record a policy denial, reject the task, select `policy_violation`,
and make no tool call. Accepted retries record the prior task, identity, changed
evidence, and new context version. Deduplication remains run-local; transport
failures still terminate without automatic retry.

## Deterministic run reports (RP-01)

The graph commits one non-counted `run_started` event, then generates one
`RunReport` in the terminal report phase. Report construction is pure: it uses
committed events and state, makes no model/target call, and does not create files.
The report records stable configuration identity, inputs, versions, counters,
committed elapsed time, termination and diagnostics, task/evidence/finding ledgers,
phase transitions, policy denials, errors, capture/truncation coverage, and grounded
flag evidence when present.

`RunOutcome.report` carries the report for library and CLI JSON consumers. Version 2
adds explicit flag/confirmed/inconclusive conclusions. Its schema is committed at
`schemas/run-report-v2.schema.json`; version 1 remains for historical compatibility.

## Persistent report artifacts (RP-02)

Live graph execution auto-writes one run directory under the configured artifact
directory: `runs/<sha256(run_id)>/report.json`, `report.md`, and content-addressed
`evidence/<sha256>` files. Evidence bytes are verified before writing and identical
content files are reused. JSON is written last, so a complete JSON report implies its
Markdown and evidence dependencies were persisted.

The artifact root and every run/evidence subdirectory are enforced as owner-only
`0700`; report, evidence, rejected-output, and evaluation files are `0600`.

JSON and Markdown derive from the same RP-01 object. Markdown states flag status,
confirmed findings, and incomplete/inconclusive status, and explicitly avoids treating
absence of findings as proof of security. `RunOutcome.report_artifacts` records
relative paths, hashes, and byte counts. Persistence failure sets
`report_persistence_failed`, preserves the selected termination reason, records a
sanitized error, and makes the CLI exit unsuccessfully.
