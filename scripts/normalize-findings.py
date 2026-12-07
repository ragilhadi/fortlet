#!/usr/bin/env python3
"""Normalize a scanner JSON report into Fortlet findings state.

Usage:
  normalize-findings.py --source trivy-image|trivy-host|lynis|posture
      --run-id ID --host HOST --report PATH --state-dir DIR [--partial]

Exit codes: 0 ok; 1 usage error; 2 report validation error; 3 state error.
Reports are untrusted input: parsed as JSON data, never executed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fortlet_findings as ff  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True,
                        choices=list(ff.SCAN_SOURCES))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--scanner", default=None)
    parser.add_argument("--scanner-version", default="")
    parser.add_argument("--start-utc", default=ff.now_utc_iso())
    parser.add_argument("--end-utc", default=ff.now_utc_iso())
    parser.add_argument("--db-timestamp-utc", default=None)
    parser.add_argument("--db-age-hours", type=float, default=None)
    parser.add_argument("--db-stale", action="store_true")
    parser.add_argument("--status", default="success",
                        choices=["success", "partial", "failed", "stale",
                                 "deferred"])
    parser.add_argument("--target-count", type=int, default=1)
    parser.add_argument("--successful-targets", type=int, default=1)
    parser.add_argument("--failed-targets", type=int, default=0)
    parser.add_argument("--skipped-targets", type=int, default=0)
    parser.add_argument("--report-paths", default="")
    args = parser.parse_args()

    try:
        with open(args.report, encoding="utf-8") as fh:
            report = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        print(f"error: report unreadable or invalid JSON: {exc}",
              file=sys.stderr)
        return 2

    if args.source in ("trivy-host", "trivy-image"):
        findings = ff.normalize_trivy_report(report, args.host, args.source,
                                             args.run_id)
    elif args.source == "lynis":
        findings = report.get("findings", [])
    elif args.source == "posture":
        findings = report.get("findings", [])
    else:
        findings = report.get("findings", [])

    store = ff.StateStore(args.state_dir, args.host)
    run_manifest = {
        "schema_version": 1,
        "run_id": args.run_id,
        "host_id": args.host,
        "scanner": args.scanner or args.source,
        "scanner_version": args.scanner_version,
        "start_utc": args.start_utc,
        "end_utc": args.end_utc,
        "db_timestamp_utc": args.db_timestamp_utc,
        "db_age_hours": args.db_age_hours,
        "target_count": args.target_count,
        "successful_targets": args.successful_targets,
        "failed_targets": args.failed_targets,
        "skipped_targets": args.skipped_targets,
        "status": args.status,
        "report_paths": [p for p in args.report_paths.split(":") if p],
        "findings_count": ff.summarize_findings(findings),
    }
    complete = store.is_complete_run(run_manifest, db_stale=args.db_stale)
    result = store.apply_findings(findings, run_manifest, complete=complete)
    summary = {
        "event": "scan_state_updated",
        "host_id": args.host,
        "scan_id": args.run_id,
        "source": args.scanner or args.source,
        "run_status": args.status,
        "authoritative": complete,
        "changes": result,
        "summary": run_manifest["findings_count"],
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
