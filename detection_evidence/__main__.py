"""Command-line interface. Run: python -m detection_evidence --help."""
from __future__ import annotations
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from . import __version__
from .core import InputError, correlate, file_manifest, iso, load_alerts, load_reviews, load_tests
from .reporting import write_reports
from .snort import normalise_snort, save_jsonl


def analyse(tests: Path, alerts: Path, reviews: Path | None, out: Path, *, grace: float, label: str, synthetic: bool) -> dict:
    if out.exists():
        raise InputError(f"output directory already exists: {out}; choose a new run directory")
    inputs = {"tests": tests, "alerts": alerts}
    if reviews is not None:
        inputs["reviews"] = reviews
    before = {key: file_manifest(path) for key, path in inputs.items()}
    report = correlate(load_tests(tests), load_alerts(alerts), load_reviews(reviews), grace)
    after = {key: file_manifest(path) for key, path in inputs.items()}
    if before != after:
        raise InputError("input files changed while reading; use stable copies")
    report.update({"generated_at": iso(datetime.now(timezone.utc)), "dataset_label": label, "synthetic": synthetic, "inputs": before})
    write_reports(report, out)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="detection-evidence", description="Offline, human-reviewed detection evidence correlation. No attacks or network calls.")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo", help="run the explicitly synthetic built-in example")
    demo.add_argument("--out", type=Path, default=Path("reports/demo"))
    run = sub.add_parser("analyse", help="analyse normalised test and alert files")
    run.add_argument("--tests", type=Path, required=True)
    run.add_argument("--alerts", type=Path, required=True)
    run.add_argument("--reviews", type=Path)
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--grace-seconds", type=float, default=0)
    run.add_argument("--dataset-label", default="Local test data")
    run.add_argument("--synthetic", action="store_true", help="mark fabricated fixtures or demonstration data")
    snort = sub.add_parser("import-snort", help="convert a documented Snort 3 alert_json subset")
    snort.add_argument("--input", type=Path, required=True)
    snort.add_argument("--output", type=Path, required=True)
    snort.add_argument("--asset-field", choices=["src_addr", "dst_addr"], required=True, help="choose which endpoint is the tested asset; never inferred")
    args = parser.parse_args(argv)
    try:
        if args.command == "import-snort":
            rows = normalise_snort(args.input, args.asset_field)
            save_jsonl(rows, args.output)
            print(f"Imported {len(rows)} alerts to {args.output}")
            return 0
        if args.command == "demo":
            data = Path(__file__).parent / "data"
            report = analyse(data / "tests.csv", data / "alerts.jsonl", data / "reviews.csv", args.out, grace=0, label="Synthetic demonstration with fictional reviews", synthetic=True)
        else:
            from .core import text
            label = text(args.dataset_label, "dataset-label")
            report = analyse(args.tests, args.alerts, args.reviews, args.out, grace=args.grace_seconds, label=label, synthetic=args.synthetic)
        print(json.dumps(report["summary"], indent=2))
        print(f"Report: {args.out / 'report.html'}")
        return 0
    except (InputError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
