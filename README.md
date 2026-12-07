# Fortlet — Small footprint. Strong defense.

Fortlet is an open-source, agentless provisioning toolkit that establishes and
continuously maintains a lightweight security baseline for fresh public VMs and
private home servers on Ubuntu 24.04 LTS (amd64/arm64).

It orchestrates proven tools (Ansible/DevSec, UFW, Docker, Trivy, Lynis,
unattended-upgrades; optional CrowdSec, Grafana Alloy, Tailscale, Cloudflare
Tunnel) instead of shipping its own scanner, firewall engine, or monitoring
stack. **Status: implementation in progress — see
[docs/implementation-status.md](docs/implementation-status.md) for what is
implemented, tested, and pending verification.**

## How it works

Provisioning is driven from a trusted controller over SSH. Ongoing maintenance
(hardening audits, CVE scanning, posture checks, OS patching) runs locally via
systemd timers, emits structured JSON to journald, and is forwarded to your
existing Grafana/Loki when configured. There is no dedicated security database,
agent, UI, or SaaS.

Two mandatory network profiles:

- `public-vm` — existing SSH keys (optionally allowlisted source CIDRs), public
  reverse proxy on 443, default-deny inbound, Docker-aware filtering.
- `home-server` — no direct LAN services; administration via OpenSSH over
  Tailscale, applications exposed only through an operator-supplied Cloudflare
  Tunnel.

## Quickstart

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-controller.txt
ansible-galaxy collection install -r requirements.yml
cp inventory/hosts.example.yml inventory/hosts.yml   # edit: fill in your host
ansible-playbook -i inventory/hosts.yml playbooks/bootstrap.yml --limit vps01 --check --diff
ansible-playbook -i inventory/hosts.yml playbooks/bootstrap.yml --limit vps01
ansible-playbook -i inventory/hosts.yml playbooks/site.yml --limit vps01
ansible-playbook -i inventory/hosts.yml playbooks/verify.yml --limit vps01
```

Read `docs/quickstart.md` (setup), `docs/public-vm.md` / `docs/home-server.md`
(profiles), `docs/security-model.md` (trust boundaries and limitations),
`docs/recovery.md` (rollback and lost access), `docs/configuration.md`
(the `fortlet:` config contract), and `docs/operations.md` (day-2 tasks).

## Status and limitations

- Unit, lint, and syntax tests run from the controller. End-to-end acceptance
  criteria (spec §18) are codified but **pending verification on disposable
  VMs**; see `docs/implementation-status.md` before trusting any profile in
  production.
- Docker iptables backend only for v1; native nftables backend is detected and
  rejected (fail closed).
- No automatic remediation, host reboots, or unattended access changes.

## License

MIT — see [LICENSE](LICENSE).
