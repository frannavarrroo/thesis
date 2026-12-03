# CTF Agent Harness

A Python research project for a master's thesis on autonomous agents in isolated
CTF laboratories. The specification is [requirements-revised.md](requirements-revised.md).

The package includes typed contracts, local configuration inspection, input preflight,
and a sequential LangGraph executor with offline model doubles and explicitly injected
HTTP/Playwright transports. Target-origin/method enforcement is verified with real
loopback servers and Chromium. Provider adapters remain deferred. Tool captures can be
committed to an injected evidence store before graph guards run; live runs export
content-addressed evidence with JSON and Markdown reports. The noninteractive `run`
command uses an explicit mock by default that reports live execution as unavailable.

## Development setup

Use Linux and Python **3.12.3** (the initial development baseline). The package accepts
Python 3.12; locks were resolved on Linux with that interpreter. Regenerate and test
locks before claiming support for another interpreter or platform.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements/dev.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation -e .
sh scripts/check.sh
```

The development lock includes the runtime dependencies and build backend. Runtime
dependencies alone can be installed with `--require-hashes -r requirements/runtime.txt`;
building/installing this project additionally needs the locked build tools from the
development environment. For a distributable wheel, run
`.venv/bin/python -m build --no-isolation` after the development installation.

Default tests disable IP sockets and exclude integration cases; Unix sockets remain
available for asyncio. The explicit integration suite enables loopback fixtures and
runs real Chromium. See the SC-01 setup below.
No environment activation is required. To use an existing environment with the check
script, set `CTF_HARNESS_PYTHON` to its **absolute** Python executable path. Checks
operate on the new package and its tests, not the historical lab source trees.

## Inspect configuration

```sh
CTF_HARNESS_CONFIG=config/deployment.example.toml .venv/bin/ctf-harness check-config
.venv/bin/ctf-harness --help
.venv/bin/ctf-harness --version
```

To create local settings, copy `config/deployment.example.toml` to
`config/deployment.toml` (ignored by Git). Without `CTF_HARNESS_CONFIG`, the checker
uses that path relative to the working directory. All file references **inside** a
deployment file resolve relative to that file's directory. Use an absolute
`CTF_HARNESS_CONFIG` when invoking the installed command from elsewhere.

Success prints JSON with structural inspection results and SHA-256 hashes of exactly
the configuration/manifest/catalogue bytes read. Invalid configuration exits with
code 2. Inspection reads local files only; it does not create artifact directories,
launch a browser, contact a model, or test the target. A successful check does not
certify the lab's network isolation or its read-only operations.

The example has no provider/model, a pinned UTF-8 byte-ceiling tokenizer and
drop-oldest trimming algorithm, no enabled actions, an empty component catalogue,
and SSRF unavailable. `live_execution_available` is always false in this milestone,
even if model settings are supplied. Procedure descriptions and arbitrary parameter
constraints are declarative contracts, not executable enforcement rules.

Credentials belong in runtime secret resources. Configuration stores only an opaque
`credential_reference`. Do not place secrets in parameters, prompts, examples, or
committed files. The checker rejects common credential parameter names; this is not
a universal secret detector. Inspection output includes configuration, so treat it
accordingly.

## Run interface (mock runtime)

After installing deployment configuration, supply exactly these three run inputs:

```sh
CTF_HARNESS_CONFIG=config/deployment.example.toml .venv/bin/ctf-harness run \
  --target-url http://example.invalid:8080 \
  --max-iterations 10 \
  --flag-regex 'FLAG\{[^}]+\}'
```

The command never prompts. Deployment settings use the same path rules as
`check-config`; they are not additional run arguments. Unknown arguments and
abbreviated run flags are rejected. Inputs pass through existing URL, integer,
and registered-origin validation. IN-02 preflight also compiles the regex and rejects
patterns matching the empty string before invoking the executor. Python's `re`
engine is used without extra flags; inline flags remain supported and pattern text
is preserved. A pattern such as `(?=FLAG)` is accepted because it cannot match `""`;
runtime matching ignores its zero-length matches on response text.

Regex preflight runs in an isolated Python subprocess with the installed
`limits.regex_seconds` budget covering worker startup, compilation, and checking
against the empty string. Timed-out workers are killed and reaped; late results
are rejected. OS process creation cannot always be interrupted, and process
creation/cleanup overhead may delay return beyond that budget.

Regex rejection prints a local `Input validation error` with one of
`regex_invalid`, `regex_matches_empty`, `regex_timeout`, or `regex_worker_failed`,
without echoing the pattern. It exits with code `2` and makes no executor, model,
or target call. Python execution callers should use
`preflight_run(run_id, inputs, inspection)` before handing state to an executor;
`RunInputs` and `initial_state` alone do not provide bounded regex validation.

The default executor makes no model or target calls. It emits a versioned JSON
terminal outcome labeled `execution_mode: "mock"`, with `status: "finished"`,
`termination_reason: "fatal_error"`, `diagnostic_code: "runtime_not_implemented"`,
and zero iteration/request counters. This mock outcome has no terminal report and is
not evidence of a lab solve. No artifact directory is created.

Exit codes are `2` for argument/input/configuration errors, `1` for unavailable
execution, executor failures, or fatal/invalid/policy outcomes, and `0` for normal
completion from an injected executor. Executor exceptions produce a sanitized
local diagnostic. Library callers can inject a `RunExecutor` with
`main(arguments, executor=executor)`; the CLI uses `MockRunExecutor` by default.
Live-model and registered-lab acceptance remain pending.

## Offline graph execution

`ctf_harness.graph.GraphRunExecutor` implements AR-01 routing using LangGraph and
injected offline adapters. Construct it with `planner`, `http_worker`, and
`browser_worker` model ports plus a `tool` port. `ScriptedModel` and `ScriptedTool`
in `ctf_harness.testing` provide ordered responses and call recording; tool results
must identify the expected task and invocation. Tests show complete HTTP/browser
cycles, alternating workers, and phase revisits in `tests/unit/test_graph.py`.

After IN-02 preflight, `await executor.run(state)` returns terminal `RunState` with
the task ledger and execution events. `await executor.execute(state)` runs the same
graph and returns the minimal `RunOutcome`. Either method consumes a fresh initialized
state. Task IDs are `task-1`, `task-2`, etc.; counted invocation IDs are
`invocation-1`, `invocation-2`, etc. The executor rejects concurrent use and closes
its tool once per accepted run. Adapters must supply fresh or reusable resources
for a later invocation; failed runs are not resumed.

The controller routes one task at a time through planner, prepare, tool, and
interpret, with guards before and after counted starts. Invalid routing proposals
terminate as `invalid_output`; adapter failures terminate as `fatal_error`. No
automatic retries or repair calls occur. Phases can be revisited, and exhaustion
or the iteration budget ends the run with one local report event. Outcomes are
labeled `mock`. Offline runs disable ambient tracing and external callbacks.

Pass this executor to `main(arguments, executor=executor)` to exercise the CLI with
scripted responses. The live graph enforces manifest action templates before tool
execution and checks each request through the supervised dispatch gate. Planner
messages use the bounded ST-04 projection with a static trusted system message,
labeled untrusted data, and at most the last six planner-channel messages. ST-05
counts the canonical message JSON with the configured UTF-8 byte ceiling and trims
memory, then history, before emitting a prompt. An unfit mandatory projection stops
as `fatal_error` with `context_overflow` before the planner model is called. Worker
prepare and interpret calls use separate fresh two-message contexts containing the
active task, template permission, dependency-linked observations, run-scoped session
identifier, and remaining limits; only interpretation receives the recorded tool
result. Worker observations use the same token bound.
Prepared tasks commit canonical action fingerprints over template identity, normalized
targets, exact ordered inputs/payloads, and a versioned material context that includes
runtime session state and evidence-linked prerequisites. Run-local deduplication
blocks undisclosed duplicates and permits at most one retry when newly cited evidence
proves the material context changed. The report event and minimal outcome do not
implement RP-02 report files or evidence artifacts. Graph outcomes include the
versioned RP-01 `RunReport`; live graph outcomes also include persisted RP-02 artifact
metadata.

## Tool capture and interrupted runs (AR-06)

Tools implement `execute(execution, *, capture)` and may call
`await capture.dispatch_request(RequestRecord(...), dispatch_callback)` to start each
request, and `capture.append_evidence(EvidenceWrite(...))` as bytes become available.
The dispatch callback is a trusted async adapter operation; it runs only after a
request unit is reserved. Redirects and browser subrequests each need their own call. IDs must be
unique within the run and identify the current task/invocation. Captures live outside
the tool return value, so a later exception or invalid result cannot erase them.
The sink validates ownership, lengths and SHA-256 hashes, then persists bytes before
accepting metadata. It closes to further writes when the tool settles.

Construct `GraphRunExecutor` with `evidence_store` and `flag_matcher` to accept evidence.
For offline use, `InMemoryEvidenceStore` and `ScriptedFlagMatcher` live in
`ctf_harness.testing.capture`. Use a fresh store per run: evidence IDs are run-local.
`ScriptedFlagMatcher` returns supplied matches and never executes a regex.
`PythonRegexFlagMatcher` runs each retained-evidence search in an isolated stdlib
`re` worker with the configured deadline, ignores zero-length matches, and keeps only
the first match by evidence commit order and character offset. The controller checks
offsets and exact text against stored decoded evidence; only textual response bodies
and DOM text reach the matcher. Missing capture dependencies fail explicitly.

The controller commits accepted evidence, started requests, and validated matches
before the post-tool guard, even after partial-response errors. Request counts
reflect accepted started-request records, not tool calls. A valid captured flag
outranks simultaneous errors and exhausted budgets. A stopped task whose tool started
but whose interpretation was skipped is `interrupted` with the selected reason,
retained evidence and errors, and no fabricated worker assessment.

Trusted offline transports can raise `ToolTimeoutError`, `RunDeadlineError`, or
`RequestLimitError` from `ctf_harness.ports` after recording partial captures. These
signal interfaces remain available, and the AR-07 supervisor also enforces real
timers and dispatch reservations. Generic tool errors retain accepted captures.

Both terminal state and `RunOutcome` include `tasks`, `evidence_index`,
`request_records`, and `flag_matches`. Evidence bytes remain readable from the
injected store. RP-02 report persistence exports content-addressed evidence and
JSON/Markdown files for live runs. `tests/unit/test_capture.py` verifies commit
ordering and interruption behavior with offline doubles.

## Deadline supervision and dispatch budgets (AR-07)

A per-run supervisor uses monotonic time to enforce `model_call_seconds`,
`tool_call_seconds`, `regex_seconds`, and `run_seconds`. The run timer starts when
initialized state is accepted; IN-02 preflight is separate. Each async operation is
raced against its own deadline and the remaining run time. Model/tool/matcher
operation expiry selects `fatal_error` with a distinct timeout code; run expiry
selects `deadline_exceeded`. Late results are discarded.

Tools now require synchronous, idempotent `abort()`, which immediately disables
target dispatch and closes active transport without waiting for cancellation.
Their async `close()` releases remaining resources and must finish cleanup when
cancelled. `FlagMatcher.match` is async and matchers also require `abort()` for
owned resources. Model invocations must settle when cancelled. All adapters and
local evidence-store operations must remain nonblocking. Timers cannot preempt
code blocking the event loop; such implementations require process isolation.

On timeout, the supervisor closes the shared request gate, aborts transport and
matcher resources, and cancels active work. Cancellation and final cleanup share
one `cancellation_grace_seconds` deadline, with time reserved for entering reporting.
A stalled cancellation path must settle after abort. If it does not, or if abort
fails, execution raises a sanitized `SupervisionError` and the executor cannot be
reused. Arbitrary code that ignores both abort and cancellation can still prevent
Python event-loop shutdown; the async adapter contract excludes that behavior.

All request callbacks share one run-wide budget, reserved before dispatch. Requests
already admitted may settle within their deadlines; no extra redirect/subrequest
can start after exhaustion. Accepted captures survive real timer expiry. After
shutdown begins, no new matching is started: retained but unprocessed captures are
marked with `matching_incomplete` in the trace. Previously completed flag matches
remain available for stop precedence. The selected termination reason remains
immutable while aborted resources close, even if the run deadline passes then.

These guarantees are tested with instrumented offline adapters, including hanging
calls, overlapping browser subrequests, redirects, stalled cancellation, and a
separate interpreter shutdown test. Live transport enforcement remains deferred.
The scripted matcher never executes a regex.
Timing assertions allow scheduler overhead; this is not a hard real-time runtime.

## Scoped HTTP and browser transports (SC-01)

`ScopedTool(ScopedHTTPTransport(target_origin), browser_action_limit=10)` implements
`ToolPort` for explicitly authorized fixtures. Pass it to `GraphRunExecutor` with
`execution_mode="live"`, the normal model ports, an evidence store, and an async
matcher. This mode labels target transport use; it does not claim a live provider
model. CLI defaults and `check-config` availability declarations remain unchanged.

The dispatch gate rejects methods other than GET/POST and origins differing in
scheme, normalized hostname, or effective port. It rejects credentials and ambiguous
URLs, strips fragments, and records sanitized `policy_denial` events. Denied attempts
invoke no request callback and consume no request unit; policy violations terminate
the graph even if an adapter catches the denial. Minimal outcomes include
`policy_denials`. Callers may supply `RequestAttempt` for methods/URLs that cannot
be represented by an admitted `RequestRecord`.

The HTTP transport uses owned asyncio/h11 streams, verified TLS, no environment
proxies, no retries, and explicit redirect hops. Every hop is checked and budgeted;
POST changes to GET on 301/302/303 and is retained on 307/308. Host overrides are
rejected. Retained bodies and partial responses are bounded by `stored_response_bytes`.
No response decompression or full capture/reporting guarantee is claimed here.

The Playwright worker owns one persistent browser context per run. All routed HTTP
requests are fulfilled by the parent HTTP relay, including frames, popups and
subresources. Service workers, WebSockets and accepted downloads are disabled. HTTP
redirects are followed by the relay, and the final response is fulfilled at the
original browser URL: final-URL metadata and relative resource resolution can differ
from native redirects. This is an explicit compatibility limit.

Abort closes parent streams and terminates the owned browser process group. Normal
completion closes the context, reaps its worker, and clears the shared cookie jar.
HTTP and browser tasks use that run-scoped jar, including browser-to-HTTP and
HTTP-to-browser cookie synchronization. Cookie values stay outside serialized state
and prompts. The live graph requires an enabled SC-04 template for each tool action.
SC-05 covers independent verification of side effects.
Existing vulnerability labs and provider connections are not enabled automatically.

Install the browser required by the locked Playwright package, then run acceptance:

```sh
PLAYWRIGHT_BROWSERS_PATH=/tmp/ctf-harness-browsers .venv/bin/python -m playwright install chromium
PLAYWRIGHT_BROWSERS_PATH=/tmp/ctf-harness-browsers sh scripts/check-integration.sh
```

Use the same browser-path setting for setup and execution. The integration suite
requires Linux with Bubblewrap and usable user/network namespaces, Chromium's OS libraries, and `openssl` for an ephemeral loopback TLS
certificate. Missing Chromium is a setup failure, not a skipped acceptance test;
older cached revisions are never substituted. Integration cases cover each SC-01
request source, redirect chains, prohibited features, denial reporting and teardown.
Their loopback counters verify zero requests at denied destinations. This verifies
the synthetic fixture scope, not arbitrary browser or network containment.

## Dependencies and browser installation

`pyproject.toml` declares compatible dependency ranges; the committed locks select
exact versions and hashes. Regenerate both locks together from the project root:

```sh
.venv/bin/pip-compile --generate-hashes --output-file requirements/runtime.txt pyproject.toml
.venv/bin/pip-compile --generate-hashes --extra dev --constraint requirements/runtime.txt --output-file requirements/dev.txt pyproject.toml
```

Add `--upgrade` to the runtime command for an intentional runtime upgrade, and to
the development command when updating development tools. Reinstall the development
lock, run the checks, and review both lock diffs. `pip-tools` itself is pinned by
the development lock. These are dependency-resolution operations and require network
access. Use `--cache-dir /tmp/ctf-harness-pip-tools` if your user cache is unavailable.

Chromium is not needed for the default offline suite. Real SC-01 integration tests
require the revision selected by the installed Playwright lock:

```sh
.venv/bin/python -m playwright install chromium
```

Use the Playwright version installed from the lock; its bundled browser metadata
selects the Chromium revision. Browser OS dependencies are a separate machine setup
step. No browser executable or browser download is included in package installation.

## Project boundaries

See [architecture](docs/architecture.md) for module ownership and future data flow,
and the [verification matrix](docs/verification-matrix.md) for implementation status.
The run interface takes `target_url`, `max_iterations`, and `flag_regex`;
deployment settings are prepared separately.

Existing files under `vulnerability_labs/`, including the Selenium-based `solve.py`,
are reference material independent of this package. Never import that solver: it
initializes a browser at module scope. Existing labs have not been registered as
approved fixtures or certified for SSRF containment/read-only operations.

Generated artifacts will live under `artifacts/<run-id>/` and are ignored by Git.
Expected flags and evaluation answers belong in evaluator-only fixtures, not model
inputs. Hosted CI, live-model evaluation, lab resets, and complete live execution remain
later milestones; SC-01 transport acceptance uses isolated synthetic fixtures.
