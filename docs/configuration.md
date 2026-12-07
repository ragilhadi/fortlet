# Configuration reference (spec §6)

The full `fortlet:` namespace and its JSON Schema live at
`schemas/config.schema.json`. All values pass validation before any
mutation; unknown keys are rejected (typo-proof configuration).

## Layered merge (deterministic)

```
playbooks/vars/fortlet-base.yml      (canonical defaults)
  < profiles/<resource>.yml          (minimal | standard | home-rich)
  < profiles/<network>.yml           (public-vm | home-server)
  < fortlet_overrides_group          (group var; partial dict)
  < fortlet_overrides                (host var; partial dict)
  < fortlet_extra_vars               (extra vars at the CLI)
```

Rules: dictionaries merge recursively (`combine(recursive=True)`); lists
REPLACE, never append; profile invariants are enforced after merge and
before mutation. Host/group flags:

- `fortlet_resource_profile` — one of `minimal`, `standard`, `home-rich`.
- `fortlet_network_profile` — defaults from group membership
  (`home_server` group → home-server).
- `fortlet_overrides` / `fortlet_overrides_group` — partial `fortlet:`
  sub-dicts merged in precedence order.

## Inventory override example

```yaml
# inventory/host_vars/vps01.yml
fortlet_overrides:
  docker:
    allowed_published_ports: [443, 8388]
  ssh:
    public_source_policy: allowlist
    allowed_cidrs: ["203.0.113.0/24"]   # documentation-only example
```

## Mandatory invariants (see schemas/config.schema.json)

- `home-server` forbids public TCP/UDP ports, published Docker ports, and
  `allow_direct_lan_services`; it requires Tailscale and cloudflared enabled
  and rejects Tailscale SSH, advertised routes, and exit nodes.
- `ssh.public_source_policy: allowlist` requires non-empty CIDRs;
  `any_key_authenticated` forbids them (no ambiguity, no silent broadening).
- v1 Docker backend is `iptables` only; `enforce_firewall: false` is
  rejected.

## Secrets

Secrets are never schema literals. Deliver via Ansible Vault or
controller-provided secret files with `no_log: true`, mode 0600, and no
debug output. Public keys are public data; private keys are never copied.
`scripts/fortlet` never shows secrets in diffs.
