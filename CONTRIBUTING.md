# Contributing

Small, reproducible improvements are welcome: input validation, tests, reviewed log
adapters, documentation corrections and report usability.

Before coding an adapter, identify the exact product/version and obtain a sanitised
fixture. State which fields are preserved, rejected or transformed. Do not silently
invent timezones, execution success, asset mappings or detection coverage.

For a change, explain the problem and expected behaviour, add a failing regression
test, implement the smallest useful fix, then run:

```bash
python -m unittest discover -s tests -v
```

Keep runtime dependencies absent unless a clear need justifies changing that design.
Do not submit secrets, customer logs, malware, exploit payloads or employer/university
material without permission. Label all fabricated examples and mock review decisions.
Do not remove conservative limitations solely to improve headline counts.

Disclose significant AI assistance in the pull-request description and review generated
code yourself. Contributions must be yours to submit and compatible with this project's
MIT licence. Maintainers should review code, tests, provenance and documentation before
merging. Review and publication are not guaranteed.
