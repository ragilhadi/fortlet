"""Unit tests: stable fingerprints, authoritative-run state transitions,
retention bounds, and the invariant that partial/stale runs never resolve.
Spec §14 and acceptance criteria A11, A12, A19."""
import os
import shutil
import tempfile

import pytest

import fortlet_findings as ff

SCRIPTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts")
)


def make_finding(check="CVE-2024-0001", sev="HIGH", fixed="1.1",
                 package="openssl", status="open"):
    return {
        "schema_version": 1,
        "host_id": "doc-host",
        "source": "trivy-image",
        "finding_id": ff.canonical_fingerprint("doc-host", "trivy-image",
                                               "img-1", check, package),
        "check_id": check,
        "package": package,
        "installed_version": "1.0",
        "fixed_version": fixed,
        "severity": sev,
        "status": status,
        "target": {"type": "image", "id": "img-1",
                   "display": "nginx:example"},
    }


def manifest(status="success", failed=0):
    return {
        "schema_version": 1,
        "run_id": "run-1",
        "host_id": "doc-host",
        "scanner": "trivy-image",
        "status": status,
        "failed_targets": failed,
        "target_count": 1,
        "successful_targets": 1,
    }


@pytest.fixture()
def store(tmp_path):
    directory = os.path.join(str(tmp_path), "state")
    return ff.StateStore(directory, "doc-host")


class TestFingerprint:
    def test_stable_over_canonical_fields(self):
        a = ff.canonical_fingerprint("h", "trivy-image", "img", "CVE-1", "pkg")
        b = ff.canonical_fingerprint("h", "trivy-image", "img", "CVE-1", "pkg")
        assert a == b
        assert a.startswith("sha256:")

    def test_changes_when_canonical_field_changes(self):
        a = ff.canonical_fingerprint("h", "trivy-image", "img", "CVE-1", "pkg")
        b = ff.canonical_fingerprint("h", "trivy-image", "img", "CVE-2", "pkg")
        assert a != b

    def test_excludes_severity_and_timestamps(self):
        # The fingerprint API takes no severity/time args by construction.
        import inspect
        signature = inspect.signature(ff.canonical_fingerprint)
        assert "severity" not in signature.parameters
        assert "timestamp" not in signature.parameters
        assert "first_seen" not in signature.parameters


class TestCompleteRun:
    def test_success_is_authoritative(self, store):
        assert store.is_complete_run(manifest("success"))

    def test_partial_never_resolves(self, store):
        assert not store.is_complete_run(manifest("partial"))

    def test_failed_never_resolves(self, store):
        assert not store.is_complete_run(manifest("failed"))

    def test_stale_never_resolves(self, store):
        assert not store.is_complete_run(manifest("stale"))

    def test_db_stale_block_authoritative(self, store):
        assert not store.is_complete_run(manifest("success"), db_stale=True)


class TestTransitions:
    def test_new_on_first_scan(self, store):
        result = store.apply_findings([make_finding()], manifest(), True)
        assert result["new"] == 1
        assert result["resolved"] == 0

    def test_unchanged_on_repeat(self, store):
        first = make_finding()
        store.apply_findings([first], manifest(), True)
        result = store.apply_findings([first], manifest(), True)
        assert result["unchanged"] == 1
        assert result["new"] == 0

    def test_resolved_only_on_complete_run(self, store):
        store.apply_findings([make_finding()], manifest(), True)
        # A partial run with no findings must NOT resolve anything.
        result_partial = store.apply_findings([], manifest("partial"), False)
        assert result_partial["resolved"] == 0
        result_ok = store.apply_findings([], manifest("success"), True)
        assert result_ok["resolved"] == 1

    def test_failed_scan_never_clears(self, store):
        store.apply_findings([make_finding()], manifest(), True)
        result = store.apply_findings([], manifest("failed"), False)
        assert result["resolved"] == 0
        state = store._read()
        open_rows = [f for f in state["findings"]
                     if f["status"] in ("open", "new")]
        assert len(open_rows) == 1

    def test_reopened_on_recurrence(self, store):
        f = make_finding()
        store.apply_findings([f], manifest(), True)
        store.apply_findings([], manifest(), True)  # resolves
        result = store.apply_findings([f], manifest(), True)
        assert result.get("reopened", 0) == 1

    def test_oom_or_partial_never_resolves(self, store):
        store.apply_findings([make_finding()], manifest(), True)
        manifest_oom = manifest("partial", failed=1)
        result = store.apply_findings([], manifest_oom, False)
        assert result["resolved"] == 0


class TestNormalize:
    @staticmethod
    def _load_report(name: str) -> dict:
        import json
        path = os.path.abspath(os.path.join(
            SCRIPTS_DIR, "..", "tests", "fixtures", name))
        with open(path, encoding="utf-8") as fh:  # noqa: PTH123
            return json.load(fh)

    def test_trivy_fixture_normalized(self):
        report = self._load_report("trivy-report.json")
        findings = ff.normalize_trivy_report(report, "doc-host",
                                             "trivy-image", "run-x")
        assert len(findings) == 2

    def test_unfixed_findings_retained(self):
        report = self._load_report("trivy-report.json")
        findings = ff.normalize_trivy_report(report, "doc-host",
                                             "trivy-image", "run-x")
        unfixed = [f for f in findings if not f["fixed_version"]]
        assert len(unfixed) == 1
        assert unfixed[0]["check_id"] == "CVE-2025-0002"

    def test_findings_match_finding_schema(self):
        import json
        import jsonschema
        report = self._load_report("trivy-report.json")
        findings = ff.normalize_trivy_report(report, "doc-host",
                                             "trivy-image", "run-x")
        schema_path = os.path.abspath(os.path.join(
            SCRIPTS_DIR, "..", "schemas", "finding.schema.json"))
        with open(schema_path, encoding="utf-8") as fh:  # noqa: PTH123
            schema = json.load(fh)
        for f in findings:
            jsonschema.validate(f, schema)

    def test_fingerprint_dedups_across_scans(self):
        report = self._load_report("trivy-report.json")
        a = ff.normalize_trivy_report(report, "doc-host", "trivy-image",
                                      "run-1")
        b = ff.normalize_trivy_report(report, "doc-host", "trivy-image",
                                      "run-2")
        assert {f["finding_id"] for f in a} == {f["finding_id"] for f in b}


class TestRetention:
    def test_old_reports_removed_within_fortlet_paths(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        old = reports / "old.json"
        old.write_text("{}")
        very_old = old.stat().st_mtime - 30 * 86400
        os.utime(old, (very_old, very_old))
        fresh = reports / "fresh.json"
        fresh.write_text("{}")
        stats = ff.cleanup_reports(str(reports), days=14,
                                   max_bytes=100 * 1024 * 1024)
        assert stats["removed"] == 1
        assert not old.exists()
        assert fresh.exists()

    def test_symlink_traversal_refused(self, tmp_path):
        reports = tmp_path / "reports"
        reports.mkdir()
        link = reports / "link.json"
        link.symlink_to(str(tmp_path))
        stats = ff.cleanup_reports(str(reports), days=0,
                                   max_bytes=100 * 1024 * 1024)
        assert stats["removed"] == 0
        assert link.exists()


class TestRunSchema:
    def test_run_manifest_fixture_matches_schema(self):
        import json
        import jsonschema
        schema_dir = os.path.abspath(os.path.join(SCRIPTS_DIR, "..",
                                                  "schemas"))
        with open(os.path.join(schema_dir, "run.schema.json")) as fh:
            schema = json.load(fh)
        fixture = json.load(open(os.path.abspath(os.path.join(
            SCRIPTS_DIR, "..", "tests", "fixtures",
            "run-manifest.json"))))  # noqa: SIM115
        jsonschema.validate(fixture, schema)
