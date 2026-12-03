# Prompt assets

Planner and worker prompts are implemented as code in `ctf_harness.prompts` with the
shared bundle revision `prompts-st08-v1`. Trusted system instructions are static;
controller facts are separated from target/model-derived `untrusted_data` in the user
message.

The planner receives at most the last six planner-channel messages in insertion
order. Worker prepare and interpret stages each receive a fresh two-message context
with no planner or worker conversation history. `utf8-byte-ceiling-v1` counts
canonical message JSON conservatively. Planner memory and worker observations are
dropped oldest-first with omission counts. An unfit mandatory projection terminates
with `context_overflow` before the model call.
