# Roadmap

## Implemented in 0.1.0a1

Offline normalised CSV/JSONL inputs; exact asset/rule/time correlation; recorded human
reviews; overlap handling; explicit inconclusive states; a narrow Snort JSON importer;
HTML/Markdown/JSON/CSV reports; synthetic fixtures; local unit and integration tests.

## Next evidence-driven milestone

Validate the Snort importer with one sanitised real export. Publish the product/version,
logger settings, regression fixture and limitations. Test a small benign/controlled
scenario end to end and compare the report manually. Do not add a broad compatibility
claim before this is done.

## Subsequent candidates — not implemented

A versioned Caldera event-log adapter; additional detection-engine adapters; a structured
review-record format with evidence references; explicit multi-rule assertions; repeated
trial summaries; a signed release and independent reproducibility review.

Cloud deployment, attack execution, packet capture and a hosted dashboard are out of
scope for the first release. Progress should be measured through useful fixes, checked
experiments and real external feedback rather than repository activity alone.
