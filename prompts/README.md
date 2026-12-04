# Prompt assets

Planner and worker prompts are implemented as code in `ctf_harness.prompts` with the
shared bundle revision `live-v3`. Trusted system instructions are static;
controller facts are separated from target/model-derived `untrusted_data` in the user
message.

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
