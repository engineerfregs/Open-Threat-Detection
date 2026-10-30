# Changelog

## 0.1.0a1 — prepared 2026-10-26

Initial AI-assisted alpha scaffold, prepared locally; not a claim of public publication.

- Add normalised test/alert/review ingestion and strict input validation.
- Add conservative candidate correlation and overlapping-test handling.
- Add standalone evidence reports, review queue and input fingerprints.
- Add explicit-subset Snort JSON conversion and synthetic fixtures.
- Add tests, a CI workflow, contribution guidance and publication instructions.

Pre-publication review on 2026-10-30:

- Reject non-string Snort IP fields instead of interpreting integers or booleans as IPs.
- Reject imported rule IDs that exceed the normalised input schema's length limit.
- Add regression coverage for invalid field types and an importer-to-analysis round trip.
- Reproduce the original 61 tests and pass the expanded 64-test suite on Windows/Python 3.12.

No real-world detection measurements, live product compatibility or external adoption
are claimed for this initial version.
