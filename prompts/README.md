# Prompt assets

The planner prompt is implemented as code in `ctf_harness.prompts` with revision
`planner-st05-v1`. The trusted system instructions are static; controller facts are
separated from target/model-derived `untrusted_data` in the user message.

The planner receives at most the last six planner-channel messages in insertion
order. `utf8-byte-ceiling-v1` counts canonical message JSON conservatively, and
`drop-oldest-items-v1` preserves mandatory control/active result data, then history,
then newest memory. Omission counts are included. An unfit mandatory projection
terminates with `context_overflow` before the model call. Workers still receive fresh
minimal contexts; ST-06 will define their complete trusted policy and labeled
task-data projection.
