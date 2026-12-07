# Recovery runbook (spec §19)

Fortlet owns and restores only its own state. Access rollback never touches
application or package state; those are operator-managed.

## Access rollback (SSH)

Recovery artifacts, taken before any change, live in `/etc/fortlet/state/`:

- `ssh/pre/...` — pre-change SSH drop-ins and effective sshd -T snapshot
- `ssh-rollback.sh` — staged restore script (root-owned, 0700)
- `fortlet-rollback-sshd.timer` — independent on-disk rollback deadline that
  survives controller loss and reboot

Manual rollback:

```bash
ansible-playbook -i inventory/hosts.yml playbooks/rollback.yml \
  -e fortlet_rollback_scope=ssh --limit <host>
```

To re-run, the transaction first verifies replacement access through a
fresh multiplexing-disabled connection; on failure, current access is
untouched and the timer stays armed.

## Firewall rollback

Snapshots: `firewall/ufw-before.txt` and
`firewall/docker-forward-before.txt`. UFW rules are re-applied from the
validated profile; the FORTLET-DOCKER chain is re-applied idempotently by
`fortlet-docker-firewall.service`. Never blanket-restore stale firewall
state after unrelated changes.

```bash
ansible-playbook -i inventory/hosts.yml playbooks/rollback.yml \
  -e fortlet_rollback_scope=firewall --limit <host>
```

## Lost keys

The last verified admin key is never removed automatically. Regain access
with a console session, add a new key with `playbooks/ssh-keys.yml`
(`-e fortlet_keys_additional=...`), verify, then remove lost fingerprints
explicitly by SHA256 fingerprint. Host keys are never rotated
automatically.

## Expired tunnel credentials

Replace `/etc/fortlet/secrets/cloudflared-token` (0600) with the new
operator-supplied token and re-run the site playbook; cloudflared restarts
and origin health is re-verified.

## Internet outage

Tunnel and tailnet are transport; physical console access is the recovery
path for a home server that loses both. Scanner runs offline use the cached
Trivy DB and mark results stale; direct alert delivery queues until
connectivity returns.

## Scanner DB stale / OOM / update failure

Stale DB: scan results are marked stale, never fresh; the next successful
run updates them. OOM/timeouts are reported as partial results. Update
failures surface as alerts; packages are not rolled back or uninstalled.

## Disk pressure

Retention cleanup is bounded to Fortlet-owned paths with symlink-traversal
refusal; check `/var/lib/fortlet/reports` size and review
`journalctl -u fortlet-cleanup.service`.

## Uninstall / adoption

Uninstall removes only Fortlet-owned components, units, and rules; it never
silently opens ingress or deletes application data: remove the timers and
services (`fortlet-*`), the FORTLET-DOCKER chain, `/etc/fortlet`,
`/var/lib/fortlet`, `/var/cache/fortlet`, `/usr/local/lib/fortlet`, and the
fortlet sshd drop-in — after confirming replacement access.
