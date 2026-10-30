# Data format — schema 1.0

Use UTF-8. CSV headings are exact and case-sensitive. JSONL means one JSON object per
non-blank line. Timestamps must include a year, seconds and timezone, such as
`2026-10-01T10:00:00Z` or `2026-10-01T11:00:00+01:00`. Internally, times become UTC.
Fractional seconds up to six decimal places are accepted.

## Tests CSV

| Column | Required | Contract |
|---|---|---|
| `test_id` | Yes | Unique stable identifier. |
| `scenario` | Yes | Human-readable description. |
| `asset_id` | Yes | Same identifier as the alert's tested asset. |
| `kind` | Yes | `adversary` or `benign`; supplied by the experimenter. |
| `execution_status` | Yes | `succeeded`, `failed` or `skipped`; never inferred from alert presence. |
| `telemetry_status` | Yes | `verified`, `missing` or `unknown`. |
| `started_at` | Yes | Inclusive start of the observed test window. |
| `ended_at` | Yes | Inclusive end; cannot precede start. |
| `expected_rule_ids` | Yes | Non-empty pipe-separated alternative rule identifiers. |
| `notes` | No | Context and evidence references; no credentials or sensitive records. |

Identifiers accept up to 160 ASCII letters, digits and `_ . : / -`, beginning with a
letter or digit. IP address literals are canonicalised; named identifiers are exact
and case-sensitive. There is no DNS lookup, hostname/IP resolution or NAT translation.
For non-IP asset names containing spaces, map both inputs to a consistent safe ID.

For Snort use the full identifier (e.g. `1:9000001:1`), including generator and revision.
Using only the SID will not match a full imported identifier. Multiple expected rules
are alternatives, not a requirement that every rule fires. Create separate cases when
the intended assertion concerns individual rule performance.

`verified` means the operator has independently checked sensor placement, collection,
time synchronisation and recording over that case's window. It must not mean merely
that an alert file exists. Explain the verification in `notes` or a companion record.
The program cannot independently check these assertions.

## Normalised alerts JSONL

```json
{"alert_id":"A-001","timestamp":"2026-10-01T10:00:10Z","asset_id":"192.0.2.10","rule_id":"1:9000001:1","message":"Synthetic example"}
```

The first four fields are required strings; `message` is optional. Alert IDs must be
unique within the input. An empty alert file is allowed. Duplicate JSON keys,
non-finite JSON numbers and non-object records are rejected.

Asset selection is meaningful: a network event has multiple endpoints. Choose the
endpoint representing the tested system before normalisation and document that choice.
Do not duplicate the same physical event for both endpoints merely to obtain matches.

## Reviews CSV

```csv
test_id,alert_id,decision,reviewer,rationale
ADV-001,A-001,confirm,Example reviewer,Synthetic example only
```

All columns are required. Decisions are `confirm`, `reject` or `uncertain`; reviewer
and rationale must be non-empty. Each `(test_id, alert_id)` pair must occur at most once
and refer to an actual candidate for this dataset and policy. Changes to asset mapping,
windows or rule IDs may invalidate old reviews. There is no cryptographic reviewer
identity verification. Do not submit fictional reviews for real data.

A generated `review_queue.csv` is a template, not ready-to-use evidence: fill its blank
reviewer and rationale fields, or remove the corresponding rows before re-running.

## Outputs

`report.json` contains the full correlation, review records, matching policy, input
file hashes and limitations. `report.html` is a standalone offline view. `report.md`
is suitable for a reviewed write-up. `results.csv` is a concise export, with potentially
formula-like text neutralised. Raw reports can contain sensitive identifiers.

Input limits: 20 MiB per file, 50,000 alert/review records, 5,000 test cases and 200,000
candidate links. Inputs are loaded into memory; this is a lab tool, not a streaming SIEM.
Split larger experiments into scoped runs. Text fields have a 4,000-character limit.
