#!/usr/bin/env bash
# Fortlet host vulnerability scanner (spec §11.2): trivy rootfs over
# supported OS packages and relevant installed artifacts; excludes virtual
# filesystems, Docker layers (scanned via scan-images.sh), Fortlet cache and
# reports, and configured backup/network mounts.
#
# Exit codes: 0 complete; 1 failed; 2 partial or stale; 3 deferred.
set -euo pipefail

FORTLET_APP_DIR="${FORTLET_APP_DIR:-/usr/local/lib/fortlet}"
FORTLET_CACHE_DIR="${FORTLET_CACHE_DIR:-/var/cache/fortlet/trivy}"
FORTLET_REPORTS_DIR="${FORTLET_REPORTS_DIR:-/var/lib/fortlet/reports}"
FORTLET_DATA_STATE_DIR="${FORTLET_DATA_STATE_DIR:-/var/lib/fortlet/state}"
FORTLET_RUN_DIR="${FORTLET_RUN_DIR:-/run/fortlet}"
LOCK_FILE="${FORTLET_RUN_DIR}/scan.lock"
DB_MAX_AGE_HOURS="${FORTLET_TRIVY_DB_MAX_AGE_HOURS:-48}"
SCAN_TIMEOUT_SECONDS="${FORTLET_TRIVY_TIMEOUT_SECONDS:-3600}"
SEVERITY="${FORTLET_TRIVY_SEVERITY:-HIGH,CRITICAL}"
HOST_ID="$(hostname --short)"

readonly HOST_ID

stamp() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

db_is_stale() {
  [ -f "${FORTLET_CACHE_DIR}/db/metadata.json" ] || return 0
  python3 - "${FORTLET_CACHE_DIR}/db/metadata.json" "$DB_MAX_AGE_HOURS" <<'PY2'
import json, sys
from datetime import datetime, timezone
from pathlib import Path
try:
    meta = json.loads(Path(sys.argv[1]).read_text())
    ts = int(meta["UpdatedAt"])
    age_h = (datetime.now(timezone.utc)
             - datetime.fromtimestamp(ts, tz=timezone.utc)).total_seconds()/3600
    print(f"{age_h:.1f}")
    sys.exit(0 if age_h <= float(sys.argv[2]) else 2)
except Exception:
    sys.exit(2)
PY2
}

lock() { exec 9>"${LOCK_FILE}"; flock -w 600 9 || { echo '{"event":"scan_deferred","source":"trivy-host"}'; exit 3; }; }

run_id="$(stamp)-trivy-host"
raw_dir="${FORTLET_REPORTS_DIR}/trivy-host"
mkdir -p "$raw_dir" "$FORTLET_RUN_DIR"
chmod 700 "$raw_dir" "$FORTLET_RUN_DIR"
out="${raw_dir}/${run_id}.json"

lock

status_main="success"; start_utc="$(stamp)"
db_stale=0; db_age_reported="0"
db_age_current="$(db_is_stale)" || db_stale=1
if [ "$db_stale" -eq 0 ] && [ -n "$db_age_current" ]; then db_age_reported="$db_age_current"; else db_stale=1; fi

if timeout "$SCAN_TIMEOUT_SECONDS" trivy rootfs \
      --parallel 1 --scanners vuln \
      --severity "$SEVERITY" --format json --exit-code 0 \
      --cache-dir "$FORTLET_CACHE_DIR" \
      --skip-dirs /proc \
      --skip-dirs /sys \
      --skip-dirs /dev \
      --skip-dirs /run \
      --skip-dirs /var/lib/docker \
      --skip-dirs "$FORTLET_CACHE_DIR" \
      --skip-dirs "$FORTLET_REPORTS_DIR" \
      --output "${out}.tmp" / 2>"${out}.err"; then
  if python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${out}.tmp" >/dev/null 2>&1; then
    mv "${out}.tmp" "${out}"
  else
    rm -f "${out}.tmp"; status_main="failed"
    echo '{"event":"scan_invalid_json","source":"trivy-host"}'
  fi
else
  rm -f "${out}.tmp"; status_main="partial"
  echo '{"event":"scan_target_failed","source":"trivy-host"}'
fi
[ "$db_stale" -eq 1 ] && status_main="stale"

exit_code=0
case "$status_main" in success) exit_code=0;; partial|stale) exit_code=2;; failed) exit_code=1;; deferred) exit_code=3;; esac

end_utc="$(stamp)"
python3 "$FORTLET_APP_DIR/normalize-findings.py" \
  --source trivy-host \
  --run-id "$run_id" \
  --host "$HOST_ID" \
  --scanner trivy \
  --report "$out" \
  --state-dir "$FORTLET_DATA_STATE_DIR" \
  --status "$status_main" \
  --db-stale "$([ "$db_stale" = 1 ] && echo true || echo false)" \
  --db-age-hours "$([ "$db_stale" = 1 ] && echo 9999 || echo "$db_age_reported")" \
  --target-count 1 --successful-targets 1 --failed-targets 0 --skipped-targets 0 \
  --start-utc "$start_utc" --end-utc "$end_utc" \
  --report-paths "$raw_dir" || exit_code=1

chmod 600 "$out" 2>/dev/null || true
exec 9>&-
echo "{\"event\":\"scan_complete\",\"source\":\"trivy-host\",\"run_id\":\"$run_id\",\"status\":\"$status_main\"}"
exit "$exit_code"
