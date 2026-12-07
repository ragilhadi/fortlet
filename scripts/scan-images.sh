#!/usr/bin/env bash
# Fortlet image vulnerability scanner (spec §11.1).
#
# Scans unique LOCAL image IDs (no accidental registry pulls), sequentially,
# with a shared cache, bounded timeout, and explicit DB freshness tracking.
# A scan failure never implies zero vulnerabilities; partial or stale runs
# are recorded as such and never resolve prior findings.
#
# Exit codes: 0 complete; 1 failed; 2 partial or stale; 3 deferred.
set -euo pipefail

FORTLET_APP_DIR="${FORTLET_APP_DIR:-/usr/local/lib/fortlet}"
FORTLET_CACHE_DIR="${FORTLET_CACHE_DIR:-/var/cache/fortlet/trivy}"
FORTLET_REPORTS_DIR="${FORTLET_REPORTS_DIR:-/var/lib/fortlet/reports}"
FORTLET_STATE_DIR="${FORTLET_DATA_STATE_DIR:-/var/lib/fortlet/state}"
FORTLET_RUN_DIR="${FORTLET_RUN_DIR:-/run/fortlet}"
LOCK_FILE="${FORTLET_RUN_DIR}/scan.lock"
DB_MAX_AGE_HOURS="${FORTLET_TRIVY_DB_MAX_AGE_HOURS:-48}"
SCAN_TIMEOUT_SECONDS="${FORTLET_TRIVY_TIMEOUT_SECONDS:-3600}"
SEVERITY="${FORTLET_TRIVY_SEVERITY:-HIGH,CRITICAL}"
SCAN_ALL="${FORTLET_TRIVY_SCAN_ALL_LOCAL_IMAGES:-true}"
HOST_ID="$(hostname --short)"

readonly HOST_ID

lock() {
  exec 9>"${LOCK_FILE}"
  # Wait boundedly for the common flock; if busy, defer (exit 3), never
  # silently skip silently or double-run expensive scans.
  if ! flock -w 600 9; then
    echo '{"event":"scan_deferred","source":"trivy-image","reason":"lock busy"}'
    exit 3
  fi
}

stamp() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

db_is_stale() {
  # Trivy stores DB metadata as JSON at <cache>/db/metadata.json: strict
  # data-only parse via jq-free python; failure to parse means unknown =>
  # treated as stale, never fresh.
  local db_dir="${FORTLET_CACHE_DIR}/db/metadata.json"
  [ -f "$db_dir" ] || return 0
  python3 - "$db_dir" "$DB_MAX_AGE_HOURS" <<'PY'
import json, sys
from datetime import datetime, timezone
from pathlib import Path

meta_path, max_age = Path(sys.argv[1]), float(sys.argv[2])
try:
    meta = json.loads(meta_path.read_text())
    ts = int(meta["UpdatedAt"])
    updated = datetime.fromtimestamp(ts, tz=timezone.utc)
    age_h = (datetime.now(timezone.utc) - updated).total_seconds() / 3600.0
    print(f"{age_h:.1f}")
    sys.exit(0 if age_h <= max_age else 2)
except Exception:
    sys.exit(2)
PY
}

run_id="$(stamp)"-trivy-image
raw_dir="${FORTLET_REPORTS_DIR}/trivy-image"
mkdir -p "$raw_dir" "${FORTLET_RUN_DIR}"
chmod 700 "$raw_dir" "${FORTLET_RUN_DIR}"
manifest="${raw_dir}/${run_id}.manifest.json"

lock

status_main="success"; failed=0; scanned=0; skipped=0; start_utc="$(stamp)"
db_stale=0; db_age_reported="0"; db_ts_reported="unknown"
if db_age_current="$(db_is_stale)"; then
  db_age_reported="$db_age_current"
  db_ts_reported="db-fresh"
else
  case $? in
    2) db_stale=1;;
    *) db_stale=1;;
  esac
fi

mapfile -t image_ids < <(docker image ls --no-trunc --format '{{.ID}}' 2>/dev/null | sort -u)
if [ "${#image_ids[@]}" -eq 0 ]; then
  echo '{"event":"scan_note","source":"trivy-image","note":"no local images"}'
  status_main="failed"; failed=1
fi

for image_id in "${image_ids[@]:-}"; do
  [ -n "$image_id" ] || continue
  out="${raw_dir}/$(echo "${image_id}" | tr ':/' '__').json"
  if timeout "${SCAN_TIMEOUT_SECONDS}" trivy image \
      --image-src docker --parallel 1 --scanners vuln \
      --severity "${SEVERITY}" --format json --exit-code 0 \
      --cache-dir "${FORTLET_CACHE_DIR}" \
      --output "${out}.tmp" "${image_id}" 2>"${out}.err"; then
    # Validate JSON before atomic rename; stdout is NOT the success signal.
    if python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "${out}.tmp" >/dev/null 2>&1; then
      mv "${out}.tmp" "${out}"
      scanned=$((scanned+1))
    else
      rm -f "${out}.tmp"; failed=$((failed+1)); status_main="partial"
      echo "{\"event\":\"scan_invalid_json\",\"source\":\"trivy-image\",\"target\":\"${image_id}\"}"
    fi
  else
    failed=$((failed+1)); status_main="partial"
    echo "{\"event\":\"scan_target_failed\",\"source\":\"trivy-image\",\"target\":\"${image_id}\"}"
  fi
done

if [ "$db_stale" = 1 ]; then status_main="stale"; fi
if [ "$failed" -gt 0 ]; then status_main="partial"; fi
if [ "$scanned" = 0 ] && [ "${#image_ids[@]}" -gt 0 ]; then status_main="failed"; fi

exit_code=0
case "$status_main" in success) exit_code=0;; partial|stale) exit_code=2;; failed) exit_code=1;; deferred) exit_code=3;; esac

# Aggregate all per-target reports into one combined report so the state
# store sees a single authoritative run for this cycle.
combined="${raw_dir}/${run_id}-combined.json"
python3 - "${combined}" -- "${@}" <<'PYC'
import json, sys, glob, os
raw_dir = os.path.dirname(sys.argv[1])
out_path = sys.argv[1]
combined = {"Artifact": None, "Results": []}
count = 0
for path in sorted(glob.glob(os.path.join(raw_dir, "sha256_*.json"))):
    try:
        report = json.load(open(path))
    except (OSError, json.JSONDecodeError):
        continue
    for result in report.get("Results", []):
        combined["Results"].append(result)
        count += 1
    if combined["Artifact"] is None and report.get("Artifact"):
        combined["Artifact"] = report["Artifact"]
with open(out_path + ".tmp", "w", encoding="utf-8") as fh:
    json.dump(combined, fh)
os.replace(out_path + ".tmp", out_path)
print(f"{{\"event\":\"reports_combined\",\"targets\":{count}}}")
PYC

end_utc="$(stamp)"
python3 "${FORTLET_APP_DIR}/normalize-findings.py" \
  --source trivy-image \
  --run-id "${run_id}" \
  --host "${HOST_ID}" \
  --scanner trivy \
  --scanner-version "$(trivy --version --output /dev/stdout 2>/dev/null | grep -o '[0-9][0-9.]*[0-9]' | head -1 || echo unknown)" \
  --report "${combined}" \
  --state-dir "${FORTLET_STATE_DIR}" \
  --status "${status_main}" \
  --db-stale "$([ "$db_stale" = 1 ] && echo true || echo false)" \
  --db-age-hours "$([ "$db_stale" = 1 ] && echo 9999 || echo "$db_age_reported")" \
  --target-count "${#image_ids[@]}" \
  --successful-targets "$scanned" \
  --failed-targets "$failed" \
  --skipped-targets 0 \
  --start-utc "$start_utc" --end-utc "$end_utc" \
  --report-paths "${raw_dir}"
scan_state_rc=$?
if [ "$scan_state_rc" -ne 0 ]; then
  echo '{"event":"state_update_failed","source":"trivy-image"}'
  exit_code=1
fi

exec 9>&-
# Print the run manifest (bounded JSON) to journald via the service stdout.
python3 - <<PY
import json, time, os
manifest = {
  "schema_version": 1, "run_id": "${run_id}", "host_id": "${HOST_ID}",
  "scanner": "trivy-image", "start_utc": "$start_utc", "end_utc": "$end_utc",
  "db_age_hours": float("${db_age_reported}") if "${db_age_reported}" != "unknown" else None,
  "target_count": ${#image_ids[@]}, "successful_targets": $scanned,
  "failed_targets": $failed, "skipped_targets": 0,
  "status": "$status_main", "report_paths": ["${raw_dir}"],
}
os.chmod("${raw_dir}", 0o700)
with open("$manifest", "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2, sort_keys=True)
os.chmod("$manifest", 0o600)
print(json.dumps({"event": "scan_complete", "source": "trivy-image", **manifest}, sort_keys=True))
PY
exit "$exit_code"
