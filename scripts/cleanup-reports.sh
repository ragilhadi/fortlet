#!/usr/bin/env bash
# Fortlet report retention cleanup (spec §14): bounded, Fortlet-paths-only,
# symlink-traversal refused, queue caps preserved; never deletes arbitrary
# Docker images or application data.
#
# Exit codes: 0 ok; 1 failed.
set -euo pipefail

FORTLET_APP_DIR="${FORTLET_APP_DIR:-/usr/local/lib/fortlet}"
FORTLET_REPORTS_DIR="${FORTLET_REPORTS_DIR:-/var/lib/fortlet/reports}"
FORTLET_QUEUE_DIR="${FORTLET_QUEUE_DIR:-/var/lib/fortlet/queue}"
FORTLET_MAX_REPORT_BYTES="${FORTLET_MAX_REPORT_BYTES:-104857600}"

python3 - "$FORTLET_APP_DIR" "$FORTLET_REPORTS_DIR" \
  "$FORTLET_MAX_REPORT_BYTES" <<'PY'
import json, os, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
import fortlet_findings as ff

reports_dir, max_bytes = Path(sys.argv[2]), int(sys.argv[3])
days = int(os.environ.get("FORTLET_REPORT_DAYS", "14"))
stats = ff.cleanup_reports(str(reports_dir), days, max_bytes)
print(json.dumps({"event": "retention_complete", "host_source": "local",
                  **stats}, sort_keys=True))
PY
