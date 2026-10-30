# Start here

**Detection Evidence Kit** is an alpha command-line tool. Its output is a report showing
which security-test/alert associations have evidence and review, which need review,
and which cannot support a conclusion.

## Try it before publishing

1. Extract the ZIP and open a terminal inside `detection-evidence-kit`.
2. Run `python -m detection_evidence demo --out reports/demo`.
3. Open `reports/demo/report.html` in your browser.
4. Run `python -m unittest discover -s tests -v`.

Python 3.11 or newer is required. On Windows you can use `py -3` instead of `python`.
There are no runtime packages to install for these commands.

The demo is entirely synthetic, including its reviewer decisions. It shows software
behaviour, not the performance of your research or an actual security deployment.

## What is ready

Source code, test fixtures, automated tests, a Snort JSON-format importer, a report
renderer, the MIT licence, contribution/security guidance and a GitHub Actions
workflow. See VALIDATION.md for what was actually run during preparation.

## Contribute or validate

Review the code and licence and run it locally. See [CONTRIBUTING.md](CONTRIBUTING.md)
for development guidance and [docs/publishing.md](docs/publishing.md) for release steps.

The first substantive extension should be a small real-lab validation: a genuine,
sanitised alert export, documented configuration, a manually checked test case and a
regression test. That will turn a tested scaffold into an output you have personally
understood, validated and improved. Native Caldera integration is a later step, not a
feature claimed for this first version.
