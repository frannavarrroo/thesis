# Offline fixtures

Tests copy the tracked synthetic deployment, manifest, and empty component catalogue
into temporary directories. They do not start or import the existing vulnerability
labs. Add recorded responses and positive/negative lab fixtures in later milestones;
do not put expected flags in planner-facing examples.

SC-01 integration fixtures are generated in temporary directories by
`tests/integration/test_scope_transports.py`: instrumented loopback servers, local
HTML pages for each request source, and an ephemeral TLS certificate. They use no
existing lab/solver imports or expected flags. Run them explicitly with
`sh scripts/check-integration.sh` after installing the locked Chromium revision.
