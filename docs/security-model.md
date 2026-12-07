# Security model (spec §2, §3, §22)

## Trust boundaries

- The Ansible controller stores private SSH keys; managed hosts receive
  public keys only.
- Fortlet is privileged during provisioning and scanning: its scripts,
  timers, state, and reports are root-owned (0750/0700) and never writable
  by unprivileged users.
- Application containers never get the Docker socket or Fortlet state.
- Scanner output, journald data, and remote logs are untrusted input:
  parsed as data, escaped or redacted when re-emitted, never executed.

## What Fortlet is NOT

- No Wazuh, Elasticsearch/OpenSearch, SIEM cluster, Redis, or dedicated
  database; no resident security agent; no web UI or SaaS control plane.
- No automatic destructive remediation, container restarts, reboots,
  account deletion, or image replacement without explicit operator
  authorization. Unattended-upgrades may restart services as packages
  require; this is documented behavior, not a promise of zero disruption.
- No complete security guarantee: no detection of zero-days, rootkits, or
  every runtime attack. A compromised root defeats local checks. Lynis's
  hardening index is heuristic, never proof of security.
- No arbitrary internet scanning: only explicitly owned hosts and approved
  endpoints are probed.

## Host identity

Host keys are verified via the provider console or pre-established
known_hosts. Host key verification is never disabled in code, CI, or docs.
Access-changing playbooks run `serial: 1`, `any_errors_fatal: true`.

## Verification honesty

Connectivity checks from the controller are necessary but not sufficient;
independent vantage points (external public, same-LAN, authorized and
unauthorized tailnet clients) belong to integration testing on disposable
VMs. A missing vantage point is **incomplete verification**, recorded in
`docs/implementation-status.md` as pending, never claimed as success.
