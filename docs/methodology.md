# Methodology and interpretation

## 1. Establish the test independently

Record execution status from the actual action evidence, not from whether the detector
alerted. Verify telemetry independently. State the tested asset and expected rules.
Do not mark a failed or skipped action as a successful attack merely because an alert
appeared nearby.

## 2. Create candidate associations

A candidate must satisfy all three criteria:

1. Exact tested-asset identifier match (canonical form for IP addresses).
2. Exact match to one of the case's expected rule IDs.
3. Timestamp in `[started_at, ended_at + grace_seconds]`, inclusive.

Grace defaults to zero and may range from zero to 3,600 seconds. There is no pre-start
grace. Use synchronised clocks. A delay allowance increases ambiguity and does not
repair an unknown clock offset.

Indexes by asset/rule and sorted timestamps avoid a full pairwise scan. Candidates
are sorted by timestamp and ID for consistent output. The same inputs and parameters
produce the same correlation; report generation timestamps will differ.

## 3. Preserve ambiguity

When a single alert is a candidate for more than one test window, it is marked shared.
It cannot contribute to a supported result even if a reviewer marks it `confirm`.
This deliberately conservative rule includes windows from inconclusive cases. Narrow
or repeat the experiment to obtain attributable events; do not simply delete competing
cases to improve a score. An exclusive independently reviewed candidate can still
support a case that also has other shared candidates.

## 4. Review actual evidence

A reviewer examines underlying logs, packet or process context, the actual test action,
competing activity and rule semantics. A label saying "malicious" does not establish
that the alert captured the intended behaviour. Record the decision and rationale.
The program records this judgement rather than substituting for it.

Only cases marked both `succeeded` and telemetry `verified` are eligible. An eligible
adversary case needs at least one exclusive reviewer-confirmed candidate for
`supported_detection`. Otherwise it is unresolved or has no supporting alert. Benign
cases use their own labels and are never pooled into the adversary denominator.

## 5. Report counts without inventing performance metrics

The supported fraction is:

```
reviewer-supported eligible adversary test cases / eligible adversary test cases
```

No eligible cases yields `null`, not zero. This is an inventory of submitted cases,
not detector accuracy, population recall, precision, an ATT&CK coverage score or a
claim of catching an APT. Unreviewed cases remain in the denominator, so the fraction
also reflects review completion. A reader should inspect the outcome counts rather
than treat this fraction as a benchmark.

Candidate timestamps are reported as `seconds_after_test_start`; this is not MTTD.
An unmatched alert is not automatically a false positive. No match is not automatically
a false negative: mappings, timing, sensor visibility or data export may be incomplete.

SHA-256 hashes identify supplied file contents. They neither authenticate the producer
nor make reports tamper-proof. Independent verification needs source custody, controlled
experiments and review outside this tool.

## Boundaries

This alpha does not inspect rule syntax, verify detection semantics, process PCAPs,
check live sensor health or assert scientific novelty. A full evaluation should add
representative benign activity, repeated trials, explicit ground truth and independent
replication. The bundled synthetic data only exercises software behaviour.
