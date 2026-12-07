# Operations (spec §13, §15, §16)

## Schedules (local, configurable in `fortlet.*`)

| Task | Schedule |
|---|---|
| Posture checks | every 15 min (monotonic, OnBootSec catch-up) |
| OS security updates | daily 01:00 |
| Image CVE scans | daily 02:00 |
| Host CVE scans | daily 03:00 |
| Retention cleanup | daily 04:00 |
| Lynis audit | Sunday 05:00 |
| Alert retry | every 15 min, bounded queue |

All calendar timers use `Persistent=true` and randomized delays; expensive
scans share one common `flock`. A busy lock produces a `deferred` event and
a retry — never a silent skip.

## Day-2 commands

```bash
systemctl list-timers 'fortlet-*'
sudo systemctl start fortlet-scan-images.service
journalctl -u fortlet-scan-images.service -f
sudo systemctl start fortlet-posture.service
journalctl -u fortlet-posture.service -f
systemctl status fortlet-docker-firewall.service
```

Check the latest verification receipt:

```bash
sudo cat /etc/fortlet/state/verify-latest.json
```

## Key rotation

```bash
ansible-playbook -i inventory/hosts.yml playbooks/ssh-keys.yml \
  -e fortlet_keys_additional=["ssh-ed25519 AAAA... doc@host"] --limit <host>
```

Removal only for explicitly listed fingerprints, after the new key verifies
independently; the last verified admin key can never be removed.

## Alerts

Events emit compact structured JSON to journald with stable service
identifiers, low-cardinality Loki labels (host, component, severity), and
redaction of token-like strings. Notify on: new HIGH/CRITICAL CVEs, fix
availability/severity changes, verified resolution, unexpected exposure,
audit regression, failed updates/scans, required reboot, disk thresholds,
and unhealthy access agents. Critical repeats respect `reminder_hours`;
bursts group; offline runs queue.

When Alloy + your existing Loki/Grafana are configured, the forwarded
journal is the alert source (`dashboards/alerts.example.yml`); direct
Telegram or GitHub Issues delivery is opt-in via `alerts.provider`.
