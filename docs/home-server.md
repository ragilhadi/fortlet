# home-server profile

Principles (spec §3): no application or administrative service listens
directly on physical LAN interfaces. Administration is OpenSSH over
Tailscale; applications are reached through an operator-managed Cloudflare
Tunnel.

## Order of operations

1. **Enrollment first, restrictions second.** If the host is not yet in a
   tailnet, enroll it from the physical console or through an explicitly
   authorized temporary bootstrap path. Fortlet installs Tailscale from the
   official signed repo and performs enrollment via a short-lived scoped
   auth key delivered through the vault (`fortlet_tailscale_auth_key`) or an
   operator console enrollment
   (`fortlet_tailscale_interactive_enroll=true`). Long-lived reusable keys
   are never generated.
2. **Verify tunnel and tailnet health before closing temporary access.**
   Tailscale SSH (the distinct authentication feature) is never enabled;
   subnet routes and exit nodes are never advertised or accepted; tailnet
   ACL/grants must authorize only administrators to TCP 22.
3. **LAN isolation is applied last:** SSH on physical interfaces is denied
   (tailscale0 only), Docker publishes no external ports, the ingress
   network is dedicated (`fortlet-ingress`), and cloudflared runs as an
   outbound-only container with no `ports`.

## Cloudflare tunnel

- The token file (`/etc/fortlet/secrets/cloudflared-token`, 0600) is the
  operator's existing remotely managed tunnel token. Fortlet never mints
  tokens or DNS records.
- Origin mappings, Cloudflare Access policies, and DNS are operator-managed;
  the tunnel is transport, not user authentication.
- Same-host isolated-Docker-network HTTP is the accepted origin transport;
  verified origin TLS when crossing trust boundaries.
- Catch-all returns an error; no wildcard route exposes arbitrary services.

## Egress

Cloudflared needs outbound TCP/UDP 7844 to tunnel endpoints plus HTTPS, DNS,
and time sync. Tailscale NAT traversal traffic is preserved. No inbound
port forwards or opened origin ports. Restrictive egress is not a v1
feature.

## Recovery

A home server without WAN may lose tunnel and tailnet access. The physical
console is the recovery path, not an automatic LAN fallback.

## Acceptance criteria

| ID | Criterion | Status |
|---|---|---|
| A06 | SSH over tailnet works; physical LAN and unauthorized tailnet client fail | pending real-VM verification |
| A07 | app reachable through Cloudflare only | pending real-VM verification |
