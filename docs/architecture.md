# Architecture and ownership

This scaffold implements data contracts, structural configuration inspection, and a
noninteractive run interface backed by an explicit mock executor. It provides no
executable agent graph, live adapter, or target tool.

## Current modules

| Boundary | Responsibility |
| --- | --- |
| `contracts` | Typed serializable records, enums, and restricted node-output schemas. |
| `config` | Read deployment TOML and referenced JSON; validate schemas/references and hash bytes. |
| `ports` | Async model/tool protocols; evidence-store and deterministic-validation protocols. |
| `testing` | Scripted model double with ordered responses and call recording. |
| `cli` | Local metadata, configuration inspection, and three-input noninteractive run command. |
| `preflight` | IN-02 run entry validation with a bounded, isolated stdlib regex worker. |
| `runtime` | Injectable async `RunExecutor`, minimal terminal `RunOutcome`, and explicit unavailable-runtime mock. |

Pydantic records reject unknown fields and freeze attributes. Collections use tuples
where practical, but JSON input dictionaries remain mutable: these are not a sandbox
or an authorization boundary. Future controller code must validate fresh snapshots
and enforce field ownership; `model_copy(update=...)` is not validated authorization.
Schema acceptance establishes record shape, not whether evidence proves a claim.

## Future runtime modules

| Module boundary | Planned responsibility |
| --- | --- |
| Controller | Own counters, task lifecycle, accepted state updates, stop precedence, cleanup. |
| Graph | LangGraph wiring for the controller's permitted transitions; no fan-out. |
| Planner/workers | LangChain-backed typed proposals and prepare/interpret stages. |
| Policy | Deterministically approve templates, scope, fingerprints, retries, and budgets. |
| Transport/runtime | Guard every target request; isolate provider traffic; manage sessions and cancellation. |
| Evidence | Append immutable captured artifacts, hashes, offsets, and metadata. |
| Validation | Evaluate registered observables against captured evidence. |
| Prompts | Construct bounded contexts from trusted policy and labeled untrusted data. |
| Reporting | Render committed state locally into JSON and Markdown, outside iteration budget. |

These runtime modules remain deferred. The interface placeholder `MockRunExecutor`
returns a terminal `fatal_error` with `runtime_not_implemented`, explicit mock mode,
and zero model/target calls. It does not simulate a controller or successful solve.
The CLI validates input/configuration contracts and calls `preflight_run` before
invoking an executor once. Preflight initializes registered run state and validates
the regex before returning that state. No interactive input or retry occurs.
Executor exceptions return a sanitized local diagnostic and a non-success exit code.
The versioned `RunOutcome` is a minimal interface result, separate from future
RP-01/RP-02 reporting; its status is always `finished`. It records run/input/lab
identity, termination reason, counters, execution mode, and a nullable diagnostic.
Serialized state transition enforcement remains deferred. Regex preflight uses
Python `re` without extra flags in an isolated stdlib-only subprocess, passing
pattern text through JSON stdin. Compilation and `search("")` share the configured
`regex_seconds` worker budget, including startup. A match on the empty string is
rejected; zero-length matches requiring nonempty input are left for FL-01 filtering.
Timeout kills/reaps the worker and rejects the invocation, as do late completion,
invalid syntax, and worker failure. Diagnostics never include the pattern.
OS process creation cannot always be interrupted; creation/cleanup can delay the
return beyond the budget. Preflight does not match target response text.
No provider SDK adapter has been selected. The `ModelPort` accepts a typed request
and returns text plus usage; parsing/validating that text remains the controller's
responsibility. The scripted double does not simulate a complete agent or enforce
timeouts. Tools take one typed HTTP request or one browser-action sequence and return
evidence references. Port methods do not themselves implement dispatch or policy.

## Intended flow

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
  with the inspected deployment, origin, lab revision, and file hashes.
- `RunState` holds the fields from the revised requirements, with zero counters,
  empty ledgers, and explicit null initial control fields. `initial_state` matches
  the target to a registered origin but does not compile regexes or start execution.
  Execution callers must use `preflight_run`, which revalidates inputs and completes
  bounded regex checking before returning initialized state.
- Planner outputs propose a task or exhaustion. Prepare outputs contain exactly one
  discriminated tool specification; interpret outputs contain an assessment.
  None exposes protected counter, configuration, or evidence-index fields.
- Evidence capture and the deterministic controller will be trusted writers.
  Model/page content stays untrusted even when it resembles instructions or JSON.
- Browser clients, HTTP sessions/cookie jars, secret values, locks, and cancellation
  resources stay outside serialized state. Opaque references connect runtime
  resources to task context without exposing credentials to prompts.

Runtime checks for cross-state references, legal transitions, budget reservation,
deduplication, claim support, matching timeouts, and secret-safe prompt projection
are deferred and are not implied by model validation in this milestone.

## Manifest semantics

A lab manifest identifies a lab's revision, origin, network, permitted actions, SSRF
policy, reset/initial-state procedures, and vulnerability validation definitions.
A validation **procedure** defines preconditions, permitted actions, and decision
rules. An **observable** specifies the measurable evidence expected by that procedure.
Component catalogue entries reference validation procedures in registered labs.

The inspector resolves those references and detects duplicate IDs/origins. It does
not execute prose procedures, interpret arbitrary parameter constraints, assess
advisories, or prove that a declared SSRF restriction is enforced. An SSRF `available`
field is a declaration awaiting runtime verification, not evidence of isolation.

File hashes identify exact local inputs; Git revisions provide change history.
Neither mechanism alone establishes that the laboratory matches its description.
The synthetic example is documentation, contains no enabled actions, and cannot
authorize requests in this milestone. Expected flags are evaluator-only data.
