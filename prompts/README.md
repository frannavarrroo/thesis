# Prompt assets

The planner prompt is implemented as code in `ctf_harness.prompts` with revision
`planner-st04-v1`. The trusted system instructions are static; controller facts are
separated from target/model-derived `untrusted_data` in the user message.

The planner receives at most the last six planner-channel messages in insertion
order. ST-05 tokenizer-based trimming and overflow handling remain future work.
Workers still receive fresh minimal contexts; ST-06 will define their complete
trusted policy and labeled task-data projection.
