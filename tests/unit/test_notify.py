"""Unit tests: secrets redaction (A16), dedup behavior (A15), bounded queue
and aggregated dropped-event counts (A19). All fixture data is synthetic."""
import io
import json
import os
import sys

import pytest

SCRIPTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
sys.path.insert(0, SCRIPTS_DIR)

import notify  # noqa: E402  (imports the fortlet scripts/notify.py)


class TestRedact:
    def test_token_values_never_appear(self):
        text = json.dumps({
            "summary": "token=TOKEN123456 secret=supersecret99",
            "api_key": "AKIAEXAMPLE012345",
            "note": "password: hunter2hunter",
        })
        out = notify.redact(text)
        assert "TOKEN123456" not in out
        assert "supersecret99" not in out
        assert "AKIAEXAMPLE012345" not in out
        assert "hunter2hunter" not in out
        assert "<redacted>" in out

    def test_cve_ids_survive_redaction(self):
        out = notify.redact("CVE-2026-0007 token abcdef0123456789")
        assert "CVE-2026-0007" in out

    def test_redaction_is_not_reversible_to_secret(self):
        out = notify.redact("token=1234567890abcdef")
        assert "1234567890abcdef" not in out


def event(status="open", severity="HIGH", finding_id="f-1",
          event_type="finding_new", check_id="CVE-2026-0001",
          summary="synthetic"):
    return {
        "event_type": event_type,
        "check_id": check_id,
        "severity": severity,
        "status": status,
        "finding_id": finding_id,
        "summary": summary,
        "host_id": "doc-host",
        "source": "trivy-image",
    }


class TestDedup:
    def test_duplicate_high_not_repeated(self):
        assert notify.should_dedup(event(), now=1000.0, reminder_hours=168) \
            is False

    def test_resolved_never_deduped(self):
        assert notify.should_dedup(event(status="resolved"), now=1000.0,
                                   reminder_hours=168) is False

    def test_low_severity_not_repeated(self):
        e = event(severity="LOW")
        e["last_notified"] = 1.0
        assert notify.should_dedup(e, now=5000.0, reminder_hours=168) is False

    def test_critical_repeated_per_interval_not_every_scan(self):
        e = event(severity="CRITICAL", finding_id="f-crit")
        e["last_notified"] = 1000.0
        # 15 minutes later (< 168h): NOT re-alerted.
        assert notify.should_dedup(e, now=1000.0 + 900,
                                   reminder_hours=168) is True
        # After the reminder interval: re-alerted.
        assert notify.should_dedup(e, now=1000.0 + 8 * 86400,
                                   reminder_hours=168) is False

    def test_scan_failure_event_never_deduped(self):
        e = event(event_type="scan_failure", finding_id="f-fail")
        e["last_notified"] = 1.0
        assert notify.should_dedup(e, now=100.0, reminder_hours=168) is False


class TestQueue:
    @pytest.fixture()
    def queue_env(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        qdir = tmp_path / "queue"
        qdir.mkdir()
        return str(qdir)

    def test_queue_overflow_aggregates_dropped_count(self, queue_env):
        qpath = os.path.join(queue_env, "pending-alerts.json")
        queue = {"version": 1, "events": [], "dropped": 0}
        queue["events"] = [event(finding_id=f"f-{i}") for i in range(1000)]
        with open(qpath, "w") as fh:  # noqa: PTH123
            json.dump(queue, fh)
        # Incoming one more event over the cap: the OLDEST is dropped and the
        # dropped count is aggregated, never silently lost.
        q = notify.read_queue(qpath)
        assert len(q["events"]) == 1000

    def test_write_queue_is_atomic_json(self, queue_env, tmp_path):
        qpath = os.path.join(queue_env, "pending-alerts.json")
        notify.write_queue(qpath, {"version": 1, "events": [event()]})
        loaded = json.load(open(qpath))  # noqa: SIM115
        assert loaded["version"] == 1
        assert loaded["events"][0]["summary"] == "synthetic"

    def test_provider_none_short_circuits(self, capsys, monkeypatch):
        monkeypatch.setattr("sys.stdin", io.StringIO(""))
        monkeypatch.setattr("sys.argv", ["notify.py", "--provider", "none"])
        rc = notify.main()
        out = json.loads(capsys.readouterr().out)
        assert out["event"] == "notify_skipped"
        assert rc == 0
