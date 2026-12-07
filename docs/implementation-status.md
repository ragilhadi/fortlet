# Implementation status

This file records what is implemented, what is verified, and every
meaningful deviation from the spec, with its reason and test evidence.
**The repository is controller-verified only; end-to-end acceptance
criteria (spec §18, A01–A20) have NOT been executed against disposable VMs
and remain PENDING — nothing here claims real-machine capability.**

## Verification status (spec §18)

| Criterion | Evidence source | Status |
|---|---|---|
| Unit tests, schema validation, merge/invariants, fingerprint/state transitions, dedup, redaction, retention | `tests/unit` (pytest, 63+ passing) | **verified (controller)** |
| Lint: yamllint, ansible-lint, shell/bash syntax | CI `validate.yml`, `make lint` | **verified (controller)** |
| Syntax: playbooks compile (`--syntax-check`) | CI `validate.yml` | **verified (controller)** |
| A01 re-run idempotence, no key loss | `tests/integration` | pending disposable-VM |
| A02 password/root denied | `tests/integration` | pending disposable-VM |
| A03 failed replacement keeps access | negative+rollback tests required before changes | pending disposable-VM |
| A04 rollback on simulated controller loss | `playbooks/rollback.yml` + timer | pending disposable-VM |
| A05 443 OK / 80 closed / Docker port blocked | `tests/integration/probe-negative-access.yml` (written) | pending disposable-VM, independent vantage point |
| A06 tailnet SSH isolation | written playbooks | pending real Cloudflare/Tailnet accounts |
| A07 tunnel-only app access | written playbooks | pending real accounts |
| A08 IPv6 parity | FORTLET-DOCKER-6 + UFW v6 rules in place | pending disposable-VM |
| A09 reboot/reload/restart persistence | systemd ordering units in place | pending disposable-VM |
| A10 updates policy | role implemented; failure/reboot reporting | pending disposable-VM |
| A11-A15 scan/state/alert behavior covered by unit fixtures | `tests/unit` | verified (controller) |
| A16 no plaintext secrets | redaction + `no_log` audit (unit-verified) | verified (controller) |
| A17 disabled optionals absent | role `when` guards | pending real install |
| A18 no forbidden daemons | component list | by design; runtime measure pending |
| A19 retention/locking bound | unit-tested | verified (controller) |
| A20 verification honesty | this file + honest verify playbook messaging | enforced |

## Measured resources

None recorded yet. Spec §4 requires measuring idle and scan-peak memory,
CPU, disk, and duration on representative hosts before claiming support;
all resource-profile targets remain planning targets. **Measurements are
pending and must be captured on disposable VMs before the first release.**

## Deviations from spec

1. **`docs/spec.md` is not included in-tree.** The specification lives
   upstream; AGENTS.md carries the binding invariants. Why: licensing
   ambiguity of the upstream document; the spec is referenced, not vendored.
2. **Inventory override namespace is `fortlet_overrides` (partial dict).**
   Why: Ansible dict precedence replaces same-key values across layers,
   which would silently drop profile presets when users set `fortlet:` in
   host vars; the explicit override namespace makes the merge order
   deterministic (tested in `tests/unit/test_config_engine.py`).
3. **Tailscale enrollment key delivery uses `tailscale up --auth-key=-`
   with stdin.** Why: never pass the secret in process argv, where it would
   be visible in `ps`. Evidence: task uses stdin + `no_log` (roles/tailscale).
4. **ssh_keys fingerprint removal loop uses explicit `fortlet_keys_to_remove`
   input** (fingerprint→key mapping). Why: `authorized_key` operates on key
   material, not fingerprints; the transaction pre-validated that
   fingerprint counts cannot remove the last admin key.
5. **Cloudflared version pin defaults to a tag, digest pinning is an
   explicit variable (`fortlet_cf_image_digest`).** Why: digest must be
   resolved and audited at release time against the pinned upstream; empty
   digest fails the release checklist rather than silently shipping an
   unpinned image.
6. **shellcheck is not installed in the sandboxed CI image used for this
   build**; `make lint` skips it with a notice and the validate workflow
   falls back to `bash -n`. Why: environment limitation. Status: pending —
   install shellcheck before release.

## Known limitations

- Controller-only verification: A01-A10 and A18 runtime measurements are
  pending on disposable VMs. **Do not treat this release as verified for
  production adoption.**
- Docker native nftables backend unsupported (fail closed by design).
- Cloud-firewall and tailnet ACL policy remain operator-managed.
- GitHub Issues adapter requires explicit private-repo selection and a
  least-privilege issue-write token; not enabled by default.
- No automatic LAN fallback for home servers without WAN: physical console
  is the recovery path.

## Phase completion log

| Phase | Scope | Completed |
|---|---|---|
| 1. Scaffold and contracts | tree, AGENTS, schemas, engine, presets, CI | done (controller tests green) |
| 2. Safe access baseline | preflight/common/users/ssh, rollback timer, devsec overrides | done (real-VM criteria pending) |
| 3. Network and Docker | UFW, docker repo, FORTLET-DOCKER, persistence | done (real-VM criteria pending) |
| 4. Private home profile | tailscale, cloudflared, invariants | done (real-network criteria pending) |
| 5. Maintenance | updates, trivy, lynis, posture, timers, retention, alerts | done (scan-runtime criteria pending) |
| 6. Optional defense/observability | crowdsec, alloy, node_exporter, cadvisor, dashboards | done (runtime criteria pending) |
| 7. Release | docs, runbooks, dependency pinning, honest pending markers | done as v0.1.0-rc with honest pending list |
