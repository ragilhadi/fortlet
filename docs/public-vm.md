# public-vm profile

Target: fresh public VMs (existing SSH keys only; no password onboarding,
no new secrets minted by Fortlet).

## What Fortlet does

- Existing-key SSH: the inventory username plus existing keys are preserved.
  Password and root logins are disabled; PubkeyAuthentication stays enabled.
- Default-deny inbound (UFW, IPv4+IPv6): only validated `public_tcp_ports`
  (default 443) and explicit SSH rules. `public_source_policy` is either
  `any_key_authenticated` or `allowlist` with a non-empty trusted CIDR list.
  There is no silent broadening of configured CIDRs.
- Docker published ports: filter is Docker-aware (FORTLET-DOCKER chain in
  DOCKER-USER with conntrack original-destination matching); only
  `docker.allowed_published_ports` pass; everything else is denied.
- Cloud firewall/security groups are operator-managed defense in depth.
  Document matching IPv4/IPv6 rules at the provider. For HTTPS-only origins
  use DNS-01 or TLS-ALPN-01 certificates on your reverse proxy; Fortlet
  never opens port 80 automatically.
- Application reverse proxy is operator-supplied (Traefik/Nginx/etc.);
  Fortlet assumes no particular certificate issuer and does not deploy an
  application proxy.

## Operator checklist

1. Verify the host key fingerprint in the provider console before the first
   connection. Never disable host key checking.
2. Choose `ssh.public_source_policy`:
   - `allowlist` (recommended when stable admin IPs exist), with CIDRs.
   - `any_key_authenticated` (key-only, no source restriction).
3. Set `firewall.public_tcp_ports` and `docker.allowed_published_ports`;
   keep them consistent with your reverse proxy.
4. Configure cloud security groups so SSH/HTTPS rules match the host policy
   (IPv4 and IPv6).

## Acceptance criteria exercised by this profile

| ID | Criterion | Status |
|---|---|---|
| A02 | key works, password+root denied | pending real-VM verification |
| A03 | failed replacement verification keeps original access | pending real-VM verification |
| A05 | 443 reachable with proxy; 80 closed; unexpected Docker port blocked | pending real-VM verification |
| A08 | IPv6 cannot bypass policy | pending real-VM verification |
| A09 | reboot/UFW reload/Docker restart preserve policy | pending real-VM verification |
