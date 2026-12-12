# Prompt assets

Planner and worker prompts are implemented as code in `ctf_harness.prompts` with the
shared bundle revision `live-v14`. Trusted system instructions are static;
controller facts are separated from target/model-derived `untrusted_data` in the user
message.

The planner system prompt uses explicit Markdown sections for role, workers and
capabilities, policy and templates, reasoning, read-only and non-destructive payloads,
strategy and adaptation, actionability and retries, output shape, and hard rules. It
states that the vulnerability scope is SQL injection and SSRF, while leaving the
choice of exploitation technique to the planner. It is adapted to the current
one-task reviewed-template architecture and does not assume FIG facts, multi-intent
output, arbitrary script execution, unsupported vulnerability classes, or a local
SQL-syntax validation tool.

The planner receives at most the last six planner-channel messages in insertion
order. Worker prepare and interpret stages each receive a fresh two-message context
with no planner or worker conversation history. `utf8-byte-ceiling-v1` counts
canonical message JSON conservatively. Planner memory and worker observations are
dropped oldest-first with omission counts. An unfit mandatory projection terminates
with `context_overflow` before the model call.

Worker interpretation evidence includes total character counts and deterministic,
untrusted HTML outlines for titles, headings, forms, inputs, and links. The model is
instructed to copy meaningful outline offsets rather than select arbitrary CSS,
script, or meta text. The planner receives the input flag regex as a controller
success condition; expected flag values remain evaluator-only. Retry metadata is
reserved for an exact repeat of the same template, method, path, and input values.
Changing any payload creates a new action with empty retry fields.

Every planner task or exhaustion response includes a required free-form `reasoning`
string. The static planner prompt asks for continuous prose covering current state,
blockers, strategy selection, designed template inputs, and adaptation to the last
worker assessment and corresponding observation. The rationale is advisory and cannot
authorize actions or override policy. It remains in planner message history and debug
model responses, but is not copied into task authorization, protected state, or the
deterministic report.

Worker interpretation may cite only evidence produced by the current task's tool
result. Prior observations and task evidence dependencies are comparison context and
must not be repeated in `evidence_ids` or `observation_spans`.

Security-relevant values discovered in retained text must be copied into observation
spans. Database, schema, table, and column names are not treated as generic
boilerplate. The HTML outline is a hint rather than an allowlist, so workers select
exact raw-text offsets when names or other indicators appear only outside the outline.

Worker interpretation also adapts the prior SQLiProbeAgent checks to the current
evidence-span schema. `explanation` must explicitly report `reflection`, `table_names`,
`column_names`, and a short result. Reflection classification covers exact, encoded,
mutated, absent, not observed, and not applicable states. The worker compares the
submitted task inputs with the recorded URL or form body and reports how that input
appears in current-task evidence.

The structured worker result includes `evidence_basis`. Positive assessments require
`result_data`, `state_change`, `error`, or `metadata`. Input echo classified as
`reflection_only`, and no-change responses, cannot support a positive assessment.

Worker prepare and interpret prompts describe strict-compatible wire shapes. Every
field must be present; nullable fields use explicit null, HTTP headers use
name/value objects, and browser steps always include selector and value. The provider
converts these wire records into the nested domain contracts after strict validation.
For BrowserWorker, the prepared browser steps must match the selected template's
reviewed `browser_sequence` exactly. HTTP-only exploitation templates cannot be assigned
to BrowserWorker.
