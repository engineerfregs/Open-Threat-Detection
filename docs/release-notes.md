# Detection Evidence Kit 0.1.0 alpha

An offline command-line toolkit for connecting controlled security tests to expected
alerts and recording human evidence review.

## Included

Normalised CSV/JSONL inputs; exact asset/rule/time-window correlation; human review
records; conservative treatment of overlapping tests and incomplete telemetry;
HTML/Markdown/JSON/CSV reports; a narrow Snort 3 JSON importer; synthetic examples;
unit and CLI integration tests; contribution and security guidance.

## Important limits

This is an AI-assisted initial alpha. Bundled observations and reviews are fabricated
fixtures, not actual research results. The Snort subset importer has synthetic tests,
not completed live-version validation. No native Caldera adapter, cloud provisioning,
attack execution, independent security audit or production-use claim is included.

A candidate match is not automatically a correct detection. Reviewer decisions and
source labels remain supplied assertions. This version does not estimate detector
precision/recall or claim ATT&CK-wide coverage.

See PROVENANCE.md, docs/methodology.md and docs/lab-validation.md before using results
in a technical or public claim. MIT licence; no upstream organisational endorsement.
