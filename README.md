# CTF Agent Harness

A Python research project for a master's thesis on autonomous agents in isolated
CTF laboratories. The specification is [requirements-revised.md](requirements-revised.md).

The package includes typed contracts, local configuration inspection, input preflight,
a sequential LangGraph executor, an OpenAI-compatible LangChain model adapter, and
explicit HTTP/Playwright transports. Tool captures are committed to an evidence store
before graph guards run; live runs export content-addressed evidence with JSON and
Markdown reports. The first live profile manages three reviewed Docker SQLi
challenges plus a parameterized negative control. SSRF and known-component
vulnerability execution remain intentionally unsupported.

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

The default example has no provider/model and therefore selects the mock runtime.
`config/deployment.live.example.toml` selects the reviewed SQLi and SSRF labs and the
OpenAI-compatible adapter. Every reviewed lab exposes class-neutral SQLi and SSRF
probe templates; the model receives opaque lab labels and must determine the useful
hypothesis from target evidence. Set a model ID supported by your provider and export
only the environment variable named by `credential_reference`. `live_execution_available`
means the local configuration is structurally complete; Docker access and credential
validity are checked when execution starts. The configured endpoint must support
schema-guided function-calling output; the adapter sends a Pydantic tool schema for each
planner or worker stage and still validates the parsed value locally.

`config/deployment.ccad.example.toml` configures the same reviewed labs for
`vllm/qwen4-35b` at `https://chat.ccad.unc.edu.ar/api`. Set `CCAD_API_KEY` in the
environment and select the profile with `CTF_HARNESS_CONFIG`. The adapter always uses
Chat Completions. This profile sends planner and worker effort through Qwen's
`chat_template_kwargs.reasoning_effort` control. The endpoint must return the
requested function calls.

`planner_reasoning_effort` controls planner reasoning independently of workers. It
accepts `none`, `low`, `medium`, `high`, or `xhigh` for `top_level` placement and
`none`, `off`, `low`, `high`, or `xhigh` for `qwen_chat_template` placement. It
defaults to `medium`. `none` omits the effort parameter. `top_level` sends nonzero
effort in the standard Chat Completions field; `qwen_chat_template` sends nonzero
effort through `extra_body.chat_template_kwargs`. Worker prepare and interpret
requests are controlled separately by `worker_reasoning_effort`.

`model_id` selects the planner model and `worker_model_id` selects the shared HTTP and
Browser worker model. If `worker_model_id` is omitted, workers use `model_id`. The
OpenAI example uses `gpt-5.4` for both roles with planner effort `high` and worker
effort `low`; the CCAD example uses `vllm/qwen4-35b` with `high` effort for both
roles.

Worker preparation and interpretation use fully required, flat wire schemas with
`strict=true` function calling. HTTP headers are emitted as name/value pairs and are
converted to the internal dictionary only after provider validation. The planner
remains schema-guided because its template inputs are dynamic.

Procedure descriptions are documentation, while enabled request rules and templates
are executable policy. SSRF proposals are authorized only through an exact destination
allowlist and a template-declared SSRF input field. Lab5 additionally enforces the
destination inside its isolated target network.

Credentials belong in runtime secret resources. Configuration stores only an opaque
`credential_reference`. Do not place secrets in parameters, prompts, examples, or
committed files. The checker rejects common credential parameter names; this is not
a universal secret detector. Inspection output includes configuration, so treat it
accordingly.

## Run interface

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

Configuration selects the executor. An unconfigured example uses the mock runtime,
which makes no model or target calls and emits `runtime_not_implemented`. A complete
live configuration starts the matching registered Docker lab, waits for its reviewed
database schema and web health checks, runs the agent graph, persists the report, and
removes the Compose project even when the run fails.

For a live SQLi run:

```sh
export OPENAI_API_KEY='...'
CTF_HARNESS_CONFIG=config/deployment.live.example.toml .venv/bin/ctf-harness run \
  --target-url http://172.30.2.10/level1.php \
  --max-iterations 30 \
  --flag-regex 'FAMAF\{[^}]+\}'
```

To use the CCAD profile instead:

```sh
export CCAD_API_KEY='...'
CTF_HARNESS_CONFIG=config/deployment.ccad.example.toml .venv/bin/ctf-harness run \
  --target-url http://172.30.2.10/level1.php \
  --max-iterations 30 \
  --flag-regex 'FAMAF\{[^}]+\}'
```

For the reviewed Lab5 SSRF fixture:

```sh
CTF_HARNESS_CONFIG=config/deployment.live.example.toml .venv/bin/ctf-harness run \
  --target-url http://172.30.5.10/ \
  --max-iterations 20 \
  --flag-regex 'FAMAF\{[^}]+\}' \
  --debug-stream --debug-stream-format jsonl
```

The Lab5 prompt exposes both SQL injection and SSRF as candidate classes. A SQLi
attempt receives the proxy's generic fetch error; the successful SSRF attempt fetches
the fixed internal flag service. Expected flags remain outside model prompts.

The `run` command streams planner reasoning and a compact
phase/objective/task summary to stdout as the harness UI. The final outcome JSON is
written to stderr. On an interactive terminal, stdout also shows a looping
`Working`, `Working.`, `Working..`, `Working...` status while waiting for the next
planner response. The final line is `Exit reason: <reason>`, including a diagnostic
code when one exists. Animation is disabled when stdout is redirected.

Add `--debug-stream` to also see LangGraph node and model activity as a readable
chat transcript on stderr:

```sh
CTF_HARNESS_CONFIG=config/deployment.live.example.toml .venv/bin/ctf-harness run \
  --target-url http://172.30.2.10/level1.php \
  --max-iterations 30 \
  --flag-regex 'FAMAF\{[^}]+\}' \
  --debug-stream 2>debug-events.log
```

The debug stream includes node start/end summaries, routing decisions, complete model
request messages, complete model responses, tool specifications/results, and
sanitized node/model errors. Roles are labeled `SYSTEM`, `USER`, and `ASSISTANT`;
routine guards are condensed and tools are shown as request/result blocks. Model
output is emitted per completed response, not token-by-token.

Use `--debug-stream-format jsonl` with `--debug-stream` for the original one-event-
per-line machine-readable representation. With JSONL debug output enabled, stderr
contains event lines followed by the final compact outcome line. Chat colors are
enabled only for a TTY and honor `NO_COLOR`. Stream output is non-authoritative: a
closed or failing stream does not change the run outcome or report. It may contain
bounded target-derived text already present in model prompts, so treat stream files
as sensitive local diagnostics.

The reviewed origins are fixed bridge addresses so preflight can bind the target
before Docker starts:

| Lab | Origin | Compose network |
| --- | --- | --- |
| HMS admin login | `http://172.30.1.10` | `172.30.1.0/24` |
| Lab 2 search level 1 | `http://172.30.2.10/level1.php` | `172.30.2.0/24` |
| Lab 3 search level 3 | `http://172.30.2.10/level3.php` | `172.30.2.0/24` |
| Parameterized control | `http://172.30.3.10` | `172.30.3.0/24` |

Lab 2 and Lab 3 share a Docker Compose network and origin but have separate lab
manifests. The target path selects exactly one lab, and only that lab's enabled action
templates are supplied to planning and tool authorization. An unmatched shared-origin
path is rejected before model or target calls.

Every reviewed lab includes a dedicated browser reconnaissance template with a fixed
reviewed browser sequence. Exploitation templates remain HTTP-only unless a browser
sequence is explicitly reviewed. `BrowserWorker` proposals are accepted only for
templates with a nonempty browser sequence; request-rule-only templates require
`HTTPWorker`.

Browser recon templates may also declare source-restricted passive asset origins.
Stylesheet, image, and font requests are allowed only when both the external origin
and resource type are reviewed by the selected template. Navigation, scripts, forms,
XHR, fetch, and HTTPWorker actions cannot use this exception. External asset requests
consume the network budget, but their response bodies are excluded from evidence and
flag matching. A reviewed font response remains a passive font asset even if its
headers contain `Content-Disposition: attachment`; actual browser downloads remain
disabled.

The runner requires Docker Compose v2, permission to use the Docker socket, and
network access to the configured model endpoint. Database health checks require the
actual challenge tables, not only a running MySQL process. The web containers run
read-only with temporary writable system paths.

Exit codes are `2` for argument/input/configuration errors, `1` for unavailable
execution, report/evidence persistence failures, or fatal/invalid/policy outcomes,
and `0` for another terminal result, including task exhaustion without a flag.
Executor exceptions produce a sanitized local diagnostic without echoing provider
errors that may contain credentials. Library callers can still inject a
`RunExecutor` with `main(arguments, executor=executor)`.

Run the complete release gate with a valid credential:

```sh
sh scripts/check-live-v1.sh
```

This runs lint/type/offline tests, the full integration suite, the frozen live
evaluation protocol, and requirement traceability export. Evaluation runs are
recorded under `artifacts/evaluation/live-sqli-v1/`; the reconciled summary is
written to `evaluations/v1/results.json`. A failed model solve remains in the result
set rather than selecting only successful runs. After preserving the per-run files,
`scripts/run-evaluation.py --recompute-only` rebuilds that summary without starting
the model or Docker.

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
separate interpreter shutdown test. The scoped HTTP and Chromium integration suite
also exercises live dispatch budgets and teardown against local fixtures.
Timing assertions allow scheduler overhead; this is not a hard real-time runtime.

## Scoped HTTP and browser transports (SC-01)

`ScopedTool(ScopedHTTPTransport(target_origin), browser_action_limit=10)` implements
`ToolPort` for explicitly authorized fixtures. Pass it to `GraphRunExecutor` with
`execution_mode="live"`, the normal model ports, an evidence store, and an async
matcher. `LiveRunExecutor` wires these components to the configured LangChain model
and Docker lab lifecycle. `check-config` does not contact Docker or the provider.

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
Only wrappers registered in the committed manifests are started automatically.
Original lab evidence and expected flags are never put in model configuration.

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
initializes a browser at module scope. The v1 Compose wrappers register three SQLi
flows with explicit request templates and fixed network addresses. They do not
certify arbitrary actions, SSRF, known-component exploitation, or labs outside the
reviewed set.

Generated artifacts will live under `artifacts/<run-id>/` and are ignored by Git.
Expected flags and evaluation answers belong in evaluator-only fixtures, not model
inputs. Docker fixture acceptance uses scripted model responses. A live-model
evaluation requires a currently valid provider credential and is not inferred from
offline or scripted tests.
