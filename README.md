# Detection Evidence Kit

**Turn controlled security tests and alerts into reviewable evidence.**

`0.1.0a1` · Python 3.11+ · MIT · No third-party runtime dependencies

Detection Evidence Kit is a small, offline command-line tool for detection engineers,
SOC practitioners and security researchers. It links declared test windows to expected
alert rules on the same asset, records human review decisions, and produces readable
reports. It does not run attacks or replace a detection engine.

**Status: alpha.** The bundled examples are fabricated fixtures, not historical research
results. The Snort importer has been tested against synthetic examples of its documented
input subset, not against a live Snort deployment. No Caldera-native importer or cloud
deployment is included in this version.

## Why this exists

A test executing successfully, an alert appearing, and a defensible detection claim are
three different things. This project keeps them separate. Candidate matches require
explicit human review before being counted as supported. Missing telemetry or failed
execution produces an inconclusive result. Shared alerts are flagged rather than
silently supporting multiple overlapping tests.

The tool records the supplied evidence and judgements; it cannot establish that input
labels, reviewer identities or conclusions are true.

## Run the demo

Extract or clone the project, then open a terminal **inside the project directory**:

```bash
python -m detection_evidence demo --out reports/demo
```

On Windows, `py -3` can be used in place of `python` where appropriate. Python 3.11 or
newer is required. The demo runs without installing packages, credentials, cloud
resources, network access or administrator privileges.

Open `reports/demo/report.html` in a browser. You also receive `report.md`, `report.json`,
`results.csv` and `review_queue.csv`. Every demo report is prominently marked synthetic.
Existing output directories are not overwritten: use a new name for each run.

The fixture deliberately includes a reviewer-supported match, an unmatched test,
missing telemetry, failed execution, a benign alert, overlapping windows, an unreviewed
candidate and a rejected candidate. All example reviews are fictional.

## Analyse your own data

Start from the schema in [docs/data-format.md](docs/data-format.md). Keep private data
in `local-data/`, which is ignored by Git.

```bash
python -m detection_evidence analyse --tests local-data/tests.csv --alerts local-data/alerts.jsonl --out reports/run-001
```

Review the candidate evidence. Copy `reports/run-001/review_queue.csv` to
`local-data/reviews.csv`. Fill in `decision`, `reviewer` and `rationale` for every retained
row; remove rows not yet ready for review. The tool deliberately rejects blank reviewers
and rationales. Then run again into a new output directory:

```bash
python -m detection_evidence analyse --tests local-data/tests.csv --alerts local-data/alerts.jsonl --reviews local-data/reviews.csv --out reports/run-002
```

A `confirm` decision means the reviewer has examined the event and supports the
association with that test. It is not a digital signature, independent validation,
or an automatic maliciousness verdict. Review uncertain links as `uncertain`, or
exclude unreviewed rows from the review file.

## Snort 3 importer

A narrow importer accepts newline-delimited Snort `alert_json` objects with numeric
`seconds`, `rule` in `GID:SID:REV` form, and explicit IP address fields. Select which
endpoint represents the tested asset; the program will not guess.

```bash
python -m detection_evidence import-snort --input examples/snort_alerts.jsonl --output reports/snort-normalised.jsonl --asset-field src_addr
```

See [docs/adapters.md](docs/adapters.md) for logger configuration, version assumptions
and limitations. Yearless timestamps are not guessed. A normalised CSV/JSONL workflow
can be used with other tools, but there is no claim of native integration with them.

## Outcomes

| Outcome | Meaning |
|---|---|
| `supported_detection` | An eligible adversary test has an exclusive candidate confirmed by the supplied reviewer. |
| `needs_review` | A candidate is unreviewed, uncertain or shared across test windows. |
| `no_supporting_alert` | No mapped candidate was found, or all candidates were rejected. Not automatically a missed detection. |
| `inconclusive` | Execution did not succeed or telemetry was not verified. |
| `reviewed_benign_alert` | A reviewer linked an alert to a declared benign test. Not a population false-positive rate. |
| `no_expected_alert` | No supported mapped alert for the benign test. Other alert types may still exist. |

Multiple expected rules are **alternatives**: one reviewer-confirmed, exclusive rule
can support the test case. This is not a check that all expected detections fired.

## What this version does not do

It does not execute Caldera operations, deploy AWS infrastructure, install Snort, capture
traffic, process PCAP files, scan with Nessus, publish to GitHub or attribute an attack
to a threat actor. It does not claim a novel detection algorithm, universal detection
accuracy or independent review. ATT&CK-wide coverage and true precision/recall are not
computed because the supplied records do not establish those denominators.

## Development

```bash
python -m unittest discover -s tests -v
```

Optional package installation, preferably in a virtual environment:

```bash
python -m pip install .
detection-evidence --version
```

Installing from source uses setuptools as a build dependency and may access the package
index. Running directly from the checked-out directory needs only Python's standard
library. A CI workflow is supplied for Python 3.11, 3.12 and 3.13 on Linux and Windows;
configured jobs are not the same as completed CI validation.

## Documentation

- [Data format](docs/data-format.md) and [methodology](docs/methodology.md)
- [Adapters](docs/adapters.md) and [first real-lab validation](docs/lab-validation.md)
- [Publish on GitHub](docs/publishing.md) and [roadmap](ROADMAP.md)
- [Contributing](CONTRIBUTING.md), [security](SECURITY.md) and [provenance](PROVENANCE.md)

## Licence and attribution

The new code, documentation and synthetic fixtures are prepared under the MIT licence;
see [LICENSE](LICENSE). Existing third-party projects are not bundled or relicensed.
This project is independent and is not endorsed by MITRE, Cisco/Snort, OpenUK, ISC2,
or a university. See [PROVENANCE.md](PROVENANCE.md) for AI assistance and scope.
