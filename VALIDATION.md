# Validation record

## Pre-publication review — 30 October 2026

Environment: Windows, Python 3.12.14. These checks were performed during the review,
separately from the original preparation report below.

- Reproduced all **61 original tests** without changing the implementation first.
- Found that the Snort importer accepted JSON integers and booleans as IP addresses,
  and could emit rule IDs longer than the analysis schema accepts. Fixed both cases.
- Passed **64 tests**, including new invalid-field and importer round-trip regressions.
- Built a wheel without downloading build or runtime dependencies; installed it into
  an isolated target directory and ran its version command and demo from outside the
  source tree. The installed demo included all bundled input files and produced the
  expected ten-case outcome inventory.
- Reviewed the input validation, correlation rules, HTML/Markdown escaping, CSV
  formula-prefix handling, output overwrite protection, licence, provenance, example
  records and CI configuration. No credentials or private log data were found in the
  intended publication files. This is a source review, not an independent audit.
- Checked the configured Snort logging fields against its official documentation and
  verified that the pinned GitHub Actions commits exist upstream.

The test runner used a workspace temporary directory because the desktop execution
sandbox restricted its default temporary directory. No application change was needed
for that environment restriction. This review generated the HTML report but did not
visually render it; the earlier rendering checks below remain historical reports.

Live Snort compatibility, real-lab detection measurements, and hosted GitHub CI have
not been established by these local checks. See `docs/lab-validation.md` for the next
validation milestone.

## Original preparation report — 26 October 2026

The following was recorded in the downloaded source package. Coverage and Linux/browser
checks have not been independently repeated during the Windows review above.

Date: 26 October 2026. Environment: Linux, Python 3.13.5.

### Reported completed

- `python -m unittest discover -s tests -v`: **61 tests passed**.
- Coverage measurement using `coverage`: **94% statement coverage** of the application
  modules (425 statements, 27 not exercised). This is not a correctness or security score.
- Built a wheel from `pyproject.toml` using setuptools without runtime dependencies.
- Installed that wheel in a new virtual environment without index/network access.
- Ran the installed `detection-evidence --version` and built-in demo from outside the
  source directory, confirming bundled sample-data availability.
- Rendered the generated HTML content in Chromium using Playwright at desktop and
  mobile viewport widths; checked the ten-case table and expandable evidence details.
  No page errors occurred in that check. Direct `file://` navigation was restricted by
  the preparation browser's policy, so the same HTML bytes were loaded as page content.
- Inspected the desktop report visually.

### Demo outcome inventory

Ten synthetic cases and six synthetic alerts produce: one reviewer-supported case,
three requiring review, two inconclusive cases, two adversary cases without supporting
alerts, one reviewed benign alert and one benign case without the expected alert.
Six adversary cases are eligible; only one has a fictional confirming review.
These are fixed software fixtures, not actual security-performance measurements.

### Not completed during original preparation

No live Snort export, Caldera operation, AWS environment, independent audit, actual
research experiment, public GitHub CI run or external adoption was tested. The supplied
Linux/Windows Python-version matrix is a workflow configuration, not proof those jobs
have run. No remote GitHub repository or release was created.

A formatter/static-linter download was unavailable in the preparation environment;
no external lint-pass claim is made. Review style and maintainability before publication.

The first live validation should follow `docs/lab-validation.md`. Re-run the suite and
record actual CI results after publication and after every substantive change.

## Hosted CI verification — 24 December 2026

The repository audit reviewed the recorded GitHub Actions run for main commit
`a159e38` (30 October 2026). The [Tests workflow run #1](https://github.com/engineerfregs/Open-Threat-Detection/actions/runs/41062143861)
reported **Success**, with all six jobs completed across Ubuntu and Windows
using Python 3.11, 3.12 and 3.13. This is hosted CI evidence, distinct from the
local validation described above.

The run recorded six Node.js 20 deprecation warnings for the checkout and
setup-python actions. Dependabot PRs [#1](https://github.com/engineerfregs/Open-Threat-Detection/pull/1)
and [#2](https://github.com/engineerfregs/Open-Threat-Detection/pull/2)
were still open at review, with 12/12 checks passing on each. Review the
action upgrades and rerun main CI after any merge before releasing.

This audit inspected existing workflow records; it did not execute new tests
or verify live Snort compatibility, real-lab detection performance, independent
review, or external adoption. The alpha was private at the time of that audit.

## Public prerelease verification — 24 December 2026

The [public alpha v0.1.0a1](https://github.com/engineerfregs/Open-Threat-Detection/releases/tag/v0.1.0a1) was released on 24 December 2026 from commit `a76c58832a611d85039472c04176f85b35019215`. The [CI run for that exact commit](https://github.com/engineerfregs/Open-Threat-Detection/actions/runs/51484352601) passed all six jobs across Ubuntu and Windows and Python 3.11, 3.12 and 3.13.

The bundled observations and reviews remain synthetic. Live Snort compatibility, detection performance, independent review and external adoption have not been verified.
