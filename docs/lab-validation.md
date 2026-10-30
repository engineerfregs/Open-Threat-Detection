# First real-lab validation

The immediate objective is a small, inspectable evidence trail—not a large attack
framework. No old dissertation artefacts are required.

## Validation record to produce

Use a private, authorised test environment and a harmless, clearly labelled test
signal. Record the system and sensor versions, exact rule, asset identity, clock
settings, action times and telemetry verification. Keep actual raw evidence locally.
Do not disable protections or expose management services merely to obtain a result.

Capture one known test action and a comparable benign control separately. Export the
alerts with the documented fields. Prepare the corresponding tests CSV. Check that
a deliberately wrong asset, wrong rule and out-of-window alert do not match. Compare
the tool's candidate list with a manual reconstruction.

Review any matched alert against the underlying evidence. Record confirm/reject/uncertain
with a clear rationale. An intentionally labelled test marker demonstrates collection
and matching; it is not a validated malicious-behaviour detector.

## Acceptance criteria for an actual compatibility claim

- A real sanitised source export, with its product version and logger settings.
- A manually checked mapping from that export into the normalised schema.
- The same correlation result from a reproducible test case and the actual run.
- Documented known limits: timestamp precision, direction, dropped records and clock drift.
- A reviewer who can explain why a candidate is related, unrelated or uncertain.
- A changelog entry distinguishing the validation from the synthetic alpha examples.

The resulting reusable output can be a fixture, regression test and short technical
walkthrough. Only publish material you have permission to share; redaction must cover
messages, identifiers, command output and metadata, not just filenames.
