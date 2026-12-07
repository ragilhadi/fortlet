#!/usr/bin/env python3
"""Fortlet findings state library: fingerprints, transitions, retention.

Untrusted scanner output is treated strictly as data: JSON is parsed, never
executed. State transitions only on complete authoritative runs for a target
(spec §14): partial, failed, stale or deferred runs NEVER resolve or clear
existing findings. A removed target is retired, not patched.

Python stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any

SCHEMA_VERSION = 1

SCAN_SOURCES = ("trivy-host", "trivy-image", "lynis", "posture",
                "crowdsec", "ssh", "firewall", "updates")

TARGET_STATE_NEW = "new"
TARGET_STATE_OPEN = "open"
TARGET_STATE_RESOLVED = "resolved"
TARGET_STATE_SUPPRESSED = "suppressed"
TARGET_STATE_UNKNOWN = "unknown"

SEVERITY_ORDER = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def now_utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def canonical_fingerprint(host_id: str, source: str, target_id: str,
                          check_id: str, package: str = "",
                          package_path: str = "") -> str:
    """Stable fingerprint over canonical fields. Excludes timestamps and
    mutable severity (spec §14)."""
    payload = "|".join([
        host_id, source, target_id, check_id, package, package_path,
    ])
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


class StateStore:
    """Root-only JSONL findings state + manifest tracking."""

    def __init__(self, state_dir: str, host_id: str):
        self.state_dir = state_dir
        self.host_id = host_id
        os.makedirs(state_dir, exist_ok=True, mode=0o700)
        self.state_file = os.path.join(state_dir, f"findings-{host_id}.json")
        self.manifest_file = os.path.join(state_dir, f"last-run-{host_id}.json")
        os.chmod(state_dir, 0o700)

    def _read(self) -> dict[str, list[dict[str, Any]]]:
        if os.path.exists(self.state_file):
            with open(self.state_file, encoding="utf-8") as fh:
                return json.load(fh)
        return {"findings": []}

    def _atomic_write(self, data: dict[str, Any]) -> None:
        tmp = self.state_file + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.state_file)

    def is_complete_run(self, run_manifest: dict[str, Any],
                        db_stale: bool = False) -> bool:
        """Only a complete authoritative run may drive transitions."""
        status = run_manifest.get("status")
        if status in ("deferred", "failed", "stale") or db_stale:
            return False
        if status == "partial":
            return False
        if (run_manifest.get("failed_targets", 0) or 0) > 0:
            return False
        return status == "success"

    def apply_findings(self, findings: list[dict[str, Any]],
                       run_manifest: dict[str, Any],
                       complete: bool) -> dict[str, Any]:
        """Merge run findings into persistent state.

        complete=False (partial/failed/stale/deferred): new findings are
        recorded but nothing is resolved, cleared or retired.
        """
        state = self._read()
        known = {f["finding_id"]: f for f in state.get("findings", [])}
        ts = now_utc_iso()
        result = {"new": 0, "updated": 0, "resolved": 0, "retired": 0,
                  "unchanged": 0}

        incoming_ids: set[str] = set()
        for raw in findings:
            fid = raw["finding_id"]
            incoming_ids.add(fid)
            prior = known.get(fid)
            if prior is not None:
                seen = prior["last_seen"] if prior["status"] != \
                    TARGET_STATE_RESOLVED else prior["last_seen"]
                if prior["status"] in (TARGET_STATE_RESOLVED,):
                    known[fid] = {**prior, "status": TARGET_STATE_OPEN,
                                  "last_seen": ts,
                                  "first_seen": prior.get("first_seen", ts)}
                    result["reopened"] = result.get("reopened", 0) + 1
                else:
                    changed = prior.get("fixed_version") != \
                        raw.get("fixed_version")
                    known[fid] = {**raw, "first_seen":
                                  prior.get("first_seen", ts),
                                  "last_seen": ts}
                    known[fid]["status"] = prior.get(
                        "status", TARGET_STATE_OPEN)
                    result["updated" if changed else "unchanged"] += 1
            else:
                entry = {**raw, "first_seen": ts, "last_seen": ts}
                known[fid] = entry
                result["new"] += 1

        if complete:
            for fid, prior in list(known.items()):
                if prior["finding_id"] not in incoming_ids and \
                        prior["status"] not in (TARGET_STATE_RESOLVED,):
                    if prior.get("source") == run_manifest.get("scanner"):
                        known[fid] = {**prior,
                                      "status": TARGET_STATE_RESOLVED,
                                      "last_seen": ts}
                        result["resolved"] += 1
        state["findings"] = self._sorted_findings(known)
        self._atomic_write(state)

        with open(self.manifest_file, "w", encoding="utf-8") as fh:
            json.dump(run_manifest, fh, indent=2, sort_keys=True)
        os.chmod(self.manifest_file, 0o600)
        return result

    @staticmethod
    def _sorted_findings(known: dict[str, dict[str, Any]]) -> list:
        def severity_key(f: dict[str, Any]) -> tuple:
            return (-SEVERITY_ORDER.get(f.get("severity", "UNKNOWN"), 0),
                    f.get("finding_id", ""))

        return sorted(known.values(), key=severity_key)


def normalize_trivy_report(report: dict[str, Any], host_id: str,
                           source: str, run_id: str) -> list[dict[str, Any]]:
    """Trivy JSON report -> normalized findings (finding.schema.json).

    Trivy output is untrusted data: only parsed, never executed.
    Includes unfixed findings; never drops them globally.
    """
    out: list[dict[str, Any]] = []
    target = report.get("Artifact") or {}
    target_id = target.get("ID") or target.get("Name") or "unknown"
    for res in report.get("Results", []):
        pkg_path = res.get("Target", "")
        for vuln in (res.get("Vulnerabilities") or []):
            check_id = vuln.get("VulnerabilityID", "unknown")
            package = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "") or ""
            status_raw = vuln.get("Status") or "affected"
            # Unfixed CVEs (no FixedVersion) are INCLUDED, never dropped.
            fid = canonical_fingerprint(host_id, source, target_id,
                                        check_id, package, pkg_path)
            out.append({
                "schema_version": SCHEMA_VERSION,
                "host_id": host_id,
                "source": source,
                "finding_id": fid,
                "target": {
                    "type": "image" if source == "trivy-image" else "host",
                    "id": target_id,
                    "display": target.get("RepoTags", [""])[0]
                    if source == "trivy-image" else "rootfs",
                },
                "check_id": check_id,
                "package": package,
                "installed_version": installed,
                "fixed_version": fixed,
                "severity": (vuln.get("Severity") or "UNKNOWN").upper(),
                "status": TARGET_STATE_OPEN,
                "remediation": "Review vendor fix and redeploy tested image"
                if fixed else ("No vendor fix available at scan time"
                               f" (upstream status: {status_raw})"),
                "scan_id": run_id,
            })
    return out


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    by_sev: dict[str, int] = {}
    suppressed = 0
    for f in findings:
        if f.get("status") == TARGET_STATE_RESOLVED:
            continue
        if f.get("status") == TARGET_STATE_SUPPRESSED:
            suppressed += 1
            continue
        sev = f.get("severity", "UNKNOWN")
        by_sev[sev] = by_sev.get(sev, 0) + 1
    return {"total": sum(by_sev.values()), "by_severity": by_sev,
            "suppressed": suppressed}


def cleanup_reports(reports_dir: str, days: int, max_bytes: int) -> dict[str, int]:
    """Bounded retention. Operates only on Fortlet-owned paths and only on
    regular files inside reports_dir; symlink traversal is refused."""
    stats = {"removed": 0, "skipped_symlink": 0, "bytes_freed": 0}
    if not os.path.isdir(reports_dir):
        return stats
    now = time.time()
    cutoff = now - days * 86400
    for root, dirs, files in os.walk(reports_dir, topdown=True, followlinks=False):
        for name in list(dirs + files):
            path = os.path.join(root, name)
            if os.path.islink(path):
                stats["skipped_symlink"] += 1
                continue
        for name in files:
            path = os.path.join(root, name)
            if os.path.islink(path):
                continue
            if not os.path.isfile(path):
                continue
            try:
                st = os.stat(path)
            except FileNotFoundError:
                continue
            if st.st_mtime < cutoff:
                os.remove(path)
                stats["removed"] += 1
                stats["bytes_freed"] += st.st_size
    return stats
