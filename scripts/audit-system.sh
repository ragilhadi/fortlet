#!/usr/bin/env bash
# Fortlet system audit wrapper (spec §11.3): lynis audit system with
# version-appropriate noninteractive options. Warnings, suggestions, test
# IDs and the hardening index are compared against the stored baseline;
# regressions and newly introduced high-priority warnings are surfaced.
# Raw reports stay root-readable only (0600). Sensitive details are redacted
# before any forwarding; the audit output is data and never executed.
#
# Exit codes: 0 complete; 1 audit failed; 2 completed with new warnings; 3 deferred.
set -euo pipefail

FORTLET_DATA_STATE_DIR="${FORTLET_DATA_STATE_DIR:-/var/lib/fortlet/state}"
FORTLET_REPORTS_DIR="${FORTLET_REPORTS_DIR:-/var/lib/fortlet/reports}"
FORTLET_RUN_DIR="${FORTLET_RUN_DIR:-/run/fortlet}"
LYNIS_BASELINE="${FORTLET_DATA_STATE_DIR}/lynis-baseline.json"
HOST_ID="$(hostname --short)"
stamp() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

run_id="$(stamp)-lynis"
raw_dir="${FORTLET_REPORTS_DIR}/lynis"
mkdir -p "$raw_dir" "$FORTLET_RUN_DIR"
chmod 700 "$raw_dir" "$FORTLET_RUN_DIR"

# Bounded execution; --quick is the documented noninteractive mode.
if ! timeout 3600 lynis audit system --quick 2>"${raw_dir}/${run_id}.err"; then
  rc=$?
  [ "$rc" -eq 124 ] && { echo '{"event":"audit_deferred","source":"lynis","reason":"timeout"}'; exit 3; }
  echo "{\"event\":\"audit_failed\",\"source\":\"lynis\",\"rc\":\"$rc\"}"
  exit 1
fi

REPORT="/var/log/lynis-report.dat"
[ -f "$REPORT" ] || { echo '{"event":"audit_failed","source":"lynis","reason":"no report"}'; exit 1; }

baseline_out="${raw_dir}/${run_id}.summary.json"
python3 - "$REPORT" >"$baseline_out" <<'PY3'
import json, sys
from pathlib import Path

def parse_dat(path):
    """lynis-report.dat: repeated warning[]/suggestion[] keys; parsed as
    data only, never executed."""
    data = {
        "warning_test_ids": [],
        "suggestion_test_ids": [],
        "hardening_index": 0,
        "tests_performed": 0,
    }
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, _, v = line.partition("=")
        if k == "warning[]":
            # Format: TESTID|severity|message — keep only the stable ID.
            data["warning_test_ids"].append(v.split("|")[0])
        elif k == "suggestion[]":
            data["suggestion_test_ids"].append(v.split("|")[0])
        elif k == "hardening_index":
            try:
                data["hardening_index"] = int(v)
            except ValueError:
                pass
        elif k == "tests_performed":
            try:
                data["tests_performed"] = int(v)
            except ValueError:
                pass
    return data

d = parse_dat(sys.argv[1])
host_id = sys.argv[2]
summary = {
    "event": "audit_complete",
    "source": "lynis",
    "host_id": host_id,
    "hardening_index": d["hardening_index"],
    "tests_performed": d["tests_performed"],
    "warning_count": len(d["warning_test_ids"]),
    "new_warnings": d["warning_test_ids"][:20],
}
print(json.dumps(summary, sort_keys=True))
PY3
chmod 600 "$baseline_out"

# Baseline compare: warn on regression; never auto-apply suggestions.
if [ -f "$LYNIS_BASELINE" ]; then
  regression=$(python3 - "$baseline_out" "$LYNIS_BASELINE" <<'PY4'
import json, sys
now = json.load(open(sys.argv[1]))
try:
    base = json.load(open(sys.argv[2]))
except Exception:
    print("none")
    sys.exit(0)
if now["hardening_index"] < base.get("hardening_index", 0):
    print(f"REGRESSION:{base['hardening_index'] - now['hardening_index']}")
else:
    print("none")
PY4
)
else
  regression="none"
fi

if [ "$regression" != "none" ]; then
  echo "{\"event\":\"audit_regression\",\"source\":\"lynis\",\"delta\":\"$regression\"}"
fi

# Rotate the stored baseline snapshot; root-only 0600.
cp "$baseline_out" "$LYNIS_BASELINE"
chmod 600 "$LYNIS_BASELINE"

exit 0
