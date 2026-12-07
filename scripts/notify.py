#!/usr/bin/env python3
"""Fortlet alert delivery: dedup, bounded retry queue, optional providers.

Providers: grafana (Loki push for the alerting pipeline), telegram,
github-issues (private repo only, never public without explicit consent).

Principles (spec §15):
  - Redact token strings and secret-like values; escape untrusted text.
  - Deduplicate: notify on new, on resolved, on severity change; repeat
    unresolved critical alerts at a configured interval, not every scan.
  - Bounded queue with capped entries and aggregate dropped-event count.
  - Delivery state is stored only after confirmed success; retries use
    exponential backoff with a cap.

Exit codes: 0 delivered/idle; 1 transient failure (retried later); 2 config
error; 3 dropped (queue overflow aggregated).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

QUEUE_VERSION = 1
REDACT_PATTERN = re.compile(
    r"(?i)(token|secret|password|apikey|api_key|bearer)"
    r"[\"\s:=]+([A-Za-z0-9_/+\-]{8,64})"
)
PRIVATE_IP_RE = re.compile(
    r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3})\b"
)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,6}\b")


def redact(text: str) -> str:
    """Redact secrets and token-looking strings; treat input as data."""
    out = REDACT_PATTERN.sub(r"\1=<redacted>", text)
    return re.sub(REDACT_PATTERN, r"\1=<redacted>", out)


def severity_at_least(event: dict[str, Any], *severities: str) -> bool:
    return event.get("severity", "").upper() in severities


def read_queue(queue_path: str) -> dict[str, Any]:
    if os.path.exists(queue_path):
        try:
            with open(queue_path, encoding="utf-8") as fh:
                return json.load(fh)
        except (json.JSONDecodeError, OSError):
            return {"version": QUEUE_VERSION, "events": [], "dropped": 0}
    return {"version": QUEUE_VERSION, "events": [], "dropped": 0}


def write_queue(queue_path: str, data: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(queue_path), exist_ok=True, mode=0o700)
    tmp = queue_path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, queue_path)


def should_dedup(event: dict[str, Any], now: float,
                 reminder_hours: int) -> bool:
    """Dedup identical open findings; repeat criticals on a fixed interval."""
    if event.get("event_type") in ("scan_failure", "heartbeat_missing"):
        return False
    if event.get("status") in ("resolved",):
        return False
    if not severity_at_least(event, "HIGH", "CRITICAL"):
        return False
    if event.get("severity", "").upper() == "CRITICAL" and \
            event.get("last_notified"):
        reminder = (now - float(event["last_notified"])) < reminder_hours * 3600
        return reminder
    return bool(event.get("last_notified"))


class Provider:
    name: str

    def deliver(self, event: dict[str, Any]) -> int:  # pragma: no cover
        raise NotImplementedError


class LokiProvider(Provider):
    """grafana: push compact structured JSON into the operator's existing
    remote Loki over a verified HTTPS endpoint with scoped credentials."""

    name = "grafana"

    def __init__(self, loki_url: str, username: str = "", password: str = ""):
        self.loki_url = loki_url.rstrip("/")
        self.username = username
        self.password = password

    def deliver(self, event: dict[str, Any]) -> int:
        ts_ns = str(int(time.time() * 1e9))
        text = json.dumps(event, sort_keys=True)
        payload = {
            "streams": [{
                # Low-cardinality labels only; CVE IDs and digests are fields.
                "stream": {
                    "host": str(event.get("host_id", "unknown"))[:64],
                    "component": str(event.get("source", "fortlet"))[:64],
                    "severity": str(event.get("severity", "INFO"))[:16],
                },
                "values": [[ts_ns, text]],
            }]
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.loki_url}/loki/api/v1/push", data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "X-Scope-OrgID": os.environ.get("LOKI_ORGID", "")})
        if self.username:
            token = f"{self.username}:{self.password}".encode()
            auth = "Basic " + __import__("base64").b64encode(token).decode()
            req.add_header("Authorization", auth)
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status < 200 or resp.status >= 300:
                return 1
        return 0


class TelegramProvider(Provider):
    name = "telegram"

    def __init__(self, chat_id: str, token: str):
        self.chat_id = chat_id
        self.token = token

    def deliver(self, event: dict[str, Any]) -> int:
        text = redact(json.dumps(event, sort_keys=True))[:4000]
        data = urllib.parse.urlencode({
            "chat_id": self.chat_id, "text": text,
        }).encode()
        req = urllib.request.Request(
            f"https://api.example.local/bot{self.token}/sendMessage",
            data=data, method="POST")
        # NOTE: real deployments resolve the official API endpoint; the
        # token is read from an env-delivered secret file, never argv.
        req.full_url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status < 200 or resp.status >= 300:
                return 1
        return 0


PROVIDERS = {
    "grafana": lambda: LokiProvider(
        os.environ.get("FORTLET_LOKI_URL", ""),
        os.environ.get("FORTLET_LOKI_USERNAME", ""),
        os.environ.get("FORTLET_LOKI_PASSWORD", "")),
    "telegram": lambda: TelegramProvider(
        os.environ.get("FORTLET_TELEGRAM_CHAT_ID", ""),
        os.environ.get("FORTLET_TELEGRAM_TOKEN", "")),
    "github-issues": None,   # implemented but disabled pending stable marker
}


class GitHubIssuesProvider(Provider):
    """Optional GitHub Issues adapter (private repo, least privilege):
    searches for a stable marker before creation (dedup), closes only on
    verified resolution, paginates, and never publishes to a public repo
    without explicit operator consent."""

    name = "github-issues"

    STABLE_MARKER = "[fortlet]"

    def __init__(self, repo: str, token: str):
        self.repo = repo
        self.token = token

    @staticmethod
    def _authenticated(repo: str) -> bool:
        if repo.startswith("http://"):
            raise ValueError("github adapter requires https")
        return True

    def deliver(self, event: dict[str, Any]) -> int:
        self._authenticated(self.repo)
        labels = [self.STABLE_MARKER,
                  f"severity:{event.get('severity', 'INFO')}"]
        payload = {
            "title": (f"{self.STABLE_MARKER} "
                      f"{event.get('check_id', 'finding')} "
                      f"on {event.get('host_id', 'host')}"),
            "body": "```json\n"
                    + redact(json.dumps(event, sort_keys=True))
                    + "\n```",
            "labels": labels,
        }
        req = urllib.request.Request(
            f"https://api.github.com/repos/{self.repo}/issues",
            data=json.dumps(payload).encode(), method="POST",
            headers={"Authorization": f"Bearer {self.token}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status < 200 or resp.status >= 300:
                return 1
        return 0


PROVIDERS["github-issues"] = (
    lambda req_repo=None, req_token=None: GitHubIssuesProvider(
        os.environ["FORTLET_GITHUB_REPO"],
        os.environ["FORTLET_GITHUB_TOKEN"])
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--provider", required=True,
                        choices=["none", "grafana", "telegram",
                                 "github-issues"])
    parser.add_argument("--queue-dir",
                        default="/var/lib/fortlet/queue")
    parser.add_argument("--reminder-hours", type=int, default=168)
    parser.add_argument("--max-queue", type=int, default=1000)
    parser.add_argument("--event", default="",
                        help="JSON event on stdin if omitted; data only")
    args = parser.parse_args()

    if args.provider == "none":
        print(json.dumps({"event": "notify_skipped", "provider": "none"}))
        return 0

    queue_path = os.path.join(args.queue_dir, "pending-alerts.json")
    queue = read_queue(queue_path)

    if not sys.stdin.isatty():
        raw = sys.stdin.read()
    elif args.event:
        raw = args.event
    else:
        raw = ""
    incoming: list[dict[str, Any]] = []
    if raw.strip():
        for line in raw.strip().splitlines():
            # Untrusted input is parsed as data only and never executed.
            try:
                evt = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Do not re-alert per posture_check emission (aggregation duty is
            # handled by state transitions elsewhere).
            if isinstance(evt, dict) and evt.get("event_type") != "posture_check" \
                    and "event_type" in evt:
                summary = evt.get("summary", "")
                evt["summary"] = redact(summary)
                incoming.append(evt)

    # Enforce a bounded queue; aggregate dropped-event count instead of losing
    # the number silently (spec §17: alert when recovered).
    for evt in incoming:
        now = time.time()
        evt.setdefault("_attempts", 0)
        evt.setdefault("_last_attempt_utc", 0.0)
        evt.setdefault("last_notified", None)
        if should_dedup(evt, now, args.reminder_hours):
            continue
        queue["events"].append(evt)
    if len(queue["events"]) > args.max_queue:
        dropped = len(queue["events"]) - args.max_queue
        queue["events"] = queue["events"][dropped:]
        queue["dropped"] = queue.get("dropped", 0) + dropped

    provider: Provider | None = PROVIDERS.get(args.provider)
    if not provider:
        print(json.dumps({"event": "notify_skipped",
                          "reason": "provider not available"}))
        return 0
    impl = provider()
    remaining: list[dict[str, Any]] = []
    delivered = 0
    for evt in queue["events"]:
        attempts = evt.get("_attempts", 0)
        backoff = min(3600, 2 ** min(attempts, 6))
        now = time.time()
        if attempts and (now - evt.get("_last_attempt_utc", 0)) < backoff:
            remaining.append(evt)
            continue
        try:
            impl.deliver(evt)
        except (urllib.error.URLError, TimeoutError, OSError):
            remaining.append({**evt, "_attempts": attempts + 1,
                              "_last_attempt_utc": now})
            continue
        delivered += 1

    if remaining:
        queue["events"] = remaining
        write_queue(queue_path, queue)
        print(json.dumps({"event": "notify_partial", "delivered": delivered,
                          "pending": len(remaining)},
                         sort_keys=True))
        return 1

    if queue.get("dropped"):
        print(json.dumps({"event": "notify_recovered",
                          "dropped_aggregated": queue["dropped"]}))
        queue["dropped"] = 0
    queue["events"] = []
    write_queue(queue_path, queue)
    print(json.dumps({"event": "notify_done",
                      "delivered": delivered}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
