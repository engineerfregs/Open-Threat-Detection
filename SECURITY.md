# Security

This alpha is an offline parser and reporting tool. It has not undergone an independent
security audit. Use controlled local copies of evidence; do not expose it as an upload
service. Input size limits reduce accidental resource exhaustion but do not provide
sandbox isolation for hostile files.

The tool makes no network requests, executes no commands from logs, uploads nothing,
and has no telemetry. HTML reports escape data, load no external resources and contain
no JavaScript. Input JSON rejects duplicate keys and non-finite numbers. Generated
CSV summary text is guarded against common spreadsheet-formula prefixes.

Reports contain asset IDs, notes, alert messages and reviewer details. They are not
anonymised automatically. Keep them in private storage. `reports/`, `local-data/`, keys,
packet captures and environment files are ignored by Git, but ignore rules do not
remove previously committed files or detect all secrets. Review staged changes before
publishing. Do not put raw sensitive data into issue templates or screenshots.

Before public release, the maintainer should enable GitHub private vulnerability
reporting or add an actively monitored private contact. Once enabled, use the
repository's Security tab to report a vulnerability. Until then, do not publish
sensitive exploit details; open only a minimal request for a private reporting channel.
No response-time or support guarantees are made for this alpha.
