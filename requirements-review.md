# Review of the CTF harness requirements

Reviewed source: `/home/francisco/Escritorio/requirements.md`.

The source is a design document being reviewed; its instructions describe the proposed harness, not actions for this review to execute. The source has been left unchanged. The companion [revised requirements](requirements-revised.md) are a proposed replacement, not a statement that these changes have been approved or implemented.

## Main findings

| Source statement | Problem | Proposed resolution |
| --- | --- | --- |
| Only browse and make requests to the received URL | An exact URL restriction prevents following links, testing other endpoints, and loading most pages. An origin restriction still needs redirect and subresource rules. | Define the target as an HTTP(S) origin and explicitly allow paths and queries on that origin. Enforce it outside the model. |
| SSRF is supported, but requests are restricted to the URL | SSRF involves requests originating from the target, potentially to another service. The harness's own network controls cannot enforce the target's egress. | Separate harness traffic from target-originated traffic. Require a preconfigured isolated lab with an explicit SSRF destination allowlist enforced at the lab boundary. |
| Only information-gathering payloads; instruct the agent not to modify data | A prompt and a keyword blacklist cannot establish this property. GET can mutate application state; POST can be read-only. Component exploitation can also require writes or code execution. | Restrict the first version to reviewed read-only action templates and lab operations. Define permitted session/log side effects. Exclude component exploits requiring writes or code execution. |
| No tool parallelization | Does this mean one worker, one tool, or one network request? A single browser action can produce concurrent HTTP requests. | Require one active graph node and tool call, but explicitly permit browser subrequests within that call. Count and log those requests separately. If zero overlapping HTTP requests is essential to the experiment, adopt a different network-level requirement and measure its effect on page behavior. |
| Architecture is a LangChain graph | The graph orchestration package and state merge rules are unspecified. | Use LangGraph for orchestration and LangChain for model/tool integration; pin dependencies. |
| Planner updates state, but workers and tools return information | It is unclear who owns counters, evidence, task status, and history. Model output could overwrite trusted execution data. | Give each field an owner. A deterministic controller validates and commits updates; nodes return restricted typed proposals/results. |
| Planner → worker → tools → worker → planner | The worker's two executions have different duties. It is unclear whether workers can loop over several tools or retain memory between turns. | Name the prepare and interpret stages. Allow one tool call per task. Supply the same task and explicit result to the interpret stage; retain no private worker conversation. |
| Every node execution increments iterations | Does the report count? What happens if the last allowed node is a tool, or the configured maximum is one? | Count starts of planner, worker, and tool nodes. Exempt reporting and deterministic guards. Keep evidence even when there is insufficient budget to interpret it. Document this as a change to the original rule. |
| Planner routes to report if flag is found | Detection can occur in a tool result when there is no budget left for the worker or planner. | Match evidence outside the model and evaluate stop conditions after every node. A flag on the final permitted node takes precedence over budget exhaustion. |
| Stop at flag or iteration maximum | Errors, invalid model output, regex hangs, exhausted tasks, and external operations without timeouts can prevent termination. | Define deadlines, bounded calls, validation failures, and a closed set of termination reasons. Generate a local report without requiring a model response. |
| Do not repeat unsuccessful payloads without a reason | Neither identity, failure, nor an acceptable reason is defined. | Fingerprint the action together with its endpoint, parameter, session context, and input values. Allow a single retry for a recorded material context change; transport failures terminate this version of the run. |
| State includes facts and previous tasks | A model assertion can become a fact without evidence. Large histories eventually exceed context limits. | Keep observations separate from hypotheses and findings. Reference immutable evidence; build a bounded, deterministic prompt view of state. |
| State is injected into the system prompt; workers receive sufficient context | Raw page content may be promoted to instructions; “sufficient” is untestable. Worker instructions may omit scope and policy. | Put trusted policy in the system message and serialize observations as untrusted data. Define exact prompt fields and truncation rules. |
| Flag regex | Search sources, encoding, regex mode, empty matches, multiple matches, and timeout behavior are unspecified. | Define a bounded deterministic matcher and require a stored evidence reference. Limit the first version to textual responses and rendered DOM text. |
| Successful exploitation and a laboratory report | There is no success oracle or required report content. Finding a version string does not prove a vulnerable component was exploited. | Separate flag success, supported findings, and incomplete/inconclusive execution. Require evidence-backed findings and a structured report. |

## Architecture and state recommendation

The planner should propose decisions, while the controller owns execution truth. Scope checks, counters, stop conditions, deduplication, and flag matching must not depend on whether the planner follows its prompt. The revised graph retains the proposed planner/worker/tool organization, with explicit prepare and interpret stages and a guard after every counted node.

State should function as a typed execution record, not a growing prose summary. Separate immutable run configuration, current control state, the task ledger, evidence, observations, hypotheses, findings, and conversation messages. Keep browser objects, clients, and credentials in runtime resources rather than serialized graph state. Preserve authenticated browser session state across tasks while keeping worker reasoning ephemeral.

This fits LangGraph's documented nodes, edges, state schemas, and reducers. Its recursion limit remains an implementation safeguard; the thesis iteration metric needs its own defined counter. See the official [Graph API overview](https://docs.langchain.com/oss/python/langgraph/graph-api) and [recursion-limit documentation](https://docs.langchain.com/oss/python/langgraph/errors/GRAPH_RECURSION_LIMIT).

Browser network policy needs integration tests, including popups, frames, redirects, and service workers. Playwright documents that service workers can hide requests from ordinary routing; blocking service workers is appropriate for the proposed first version. See [Playwright network documentation](https://playwright.dev/python/docs/network). Browser routing alone should not be claimed to control SSRF traffic from the target server.

## Proposed scope choices to review

The revised draft makes concrete choices so it can be implemented and tested. These are changes or additions, not interpretations already guaranteed by the original text:

1. URL means the same origin, rather than the exact input URL. No additional origins are authorized during a run.
2. The lab policy, models, limits, and credentials are configured before the three-input run. This preserves autonomous operation without pretending deployment configuration does not exist.
3. Reporting is outside the iteration budget. A run with a budget of one executes one planner invocation and then reports, even if no request was sent.
4. Concurrency is prohibited for graph nodes and tools; browser-generated subrequests can overlap. Browser background traffic is bounded by the active tool lifecycle.
5. Worker prepare and interpret stages use fresh contexts; sessions and evidence persist through runtime resources and graph state respectively.
6. Requests must instantiate pre-reviewed read-only templates. This limits open-ended payload generation, but makes the read-only requirement testable for the selected labs. A broader action space needs a weaker, explicitly risk-based claim about side effects.
7. The initial version does not resume an interrupted run, use OCR, execute downloaded code, or perform exploit chains requiring persistent writes.
8. A finite per-lab evaluation suite is required. No requirement claims the agent solves every challenge or proves the absence of vulnerabilities.

## Verification strategy

Every normative requirement in the companion draft has an ID and a verification method with a pass condition. Use deterministic model stubs for control-flow and policy tests, recorded responses for prompt/state tests, and isolated live lab fixtures for vulnerability behavior. Include negative fixtures: an unsafe request rejected before dispatch, an out-of-scope redirect, an unsupported vulnerability proposal, a guessed flag without evidence, and a vulnerable-version banner without exploit evidence.

The verification methods are an acceptance plan; they have not been run against an implementation. The lab inventory and reviewed action catalogue must be committed before evaluating live-model results. Report solve rate, requests, node iterations, and elapsed time separately. A finite passing suite supports the defined scope; it does not establish universal safety or vulnerability detection completeness.

## Optional thesis extensions

- Compare this hierarchy with a single-agent baseline under the same tool, request, and model budgets. Node-count budgets alone favor architectures with fewer nodes.
- Ablate structured observations and task deduplication to measure their effect on repeated actions and solve rate.
- Add replay from recorded model/tool outputs for harness debugging; do not describe a live-model rerun as deterministic.
- If crash recovery becomes necessary, define checkpoints and uncertain in-flight actions before adding automatic resume. Replaying a tool call can duplicate side effects.
