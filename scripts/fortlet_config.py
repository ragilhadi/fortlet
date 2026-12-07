#!/usr/bin/env python3
"""Fortlet configuration engine: deterministic merge, validation, invariants.

Merge precedence (later wins):
    role defaults < resource preset < network preset < inventory
    group vars < host vars < explicit extra vars.

Merge rules:
    - Dicts merge recursively and deterministically.
    - Lists REPLACE, never append implicitly.
    - Profile invariants are enforced AFTER merge and BEFORE mutation.
    - Any failure to validate means "reject before mutation": callers must
      abort the run when an exception is raised.

Python stdlib only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
from typing import Any

try:
    import jsonschema

    _HAVE_JSONSCHEMA = True
except ImportError:  # pragma: no cover - exercised on controller without deps
    _HAVE_JSONSCHEMA = False

SCHEMA_DIR_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "schemas"
)

REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

VALID_NETWORK_PROFILES = ("public-vm", "home-server")
VALID_RESOURCE_PROFILES = ("minimal", "standard", "home-rich")


class ConfigError(ValueError):
    """Configuration rejected before mutation."""


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Deterministic recursive dict merge. Lists and scalars replace."""
    merged: dict[str, Any] = {}
    for key in sorted(set(base) | set(override)):
        if key in base and key in override:
            if isinstance(base[key], dict) and type(base[key]) is dict \
               and isinstance(override[key], dict) and type(override[key]) is dict:
                merged[key] = deep_merge(base[key], override[key])
            else:
                merged[key] = override[key]
        elif key in base:
            merged[key] = base[key]
        else:
            merged[key] = override[key]
    return merged


def validate_cidrs(cidrs: list[str], context: str) -> None:
    for cidr in cidrs:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ConfigError(f"{context}: invalid CIDR {cidr!r}: {exc}") from exc


VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
VALID_ALERT_PROVIDERS = {"none", "grafana", "telegram", "github-issues"}


ALLOWED_FORTLET_KEYS = {
    "network_profile", "resource_profile", "timezone", "admin", "ssh",
    "firewall", "docker", "tailscale", "cloudflare_tunnel", "updates",
    "trivy", "lynis", "posture", "crowdsec", "monitoring", "alerts",
    "retention",
}

ALLOWED_COMPONENT_KEYS = {
    "admin": {"username", "preserve_existing_keys",
              "additional_public_key_files", "additional_public_keys",
              "allow_password_bootstrap"},
    "ssh": {"port", "public_source_policy", "allowed_cidrs",
            "password_authentication", "permit_root_login",
            "rollback_timeout_seconds"},
    "firewall": {"public_tcp_ports", "public_udp_ports",
                 "external_interfaces", "allow_direct_lan_services", "ipv6"},
    "docker": {"enabled", "firewall_backend", "allowed_published_ports",
               "enforce_firewall", "install_compose_plugin", "log_max_size",
               "log_max_files"},
    "tailscale": {"enabled", "use_tailscale_ssh", "accept_routes",
                  "advertise_routes", "advertise_exit_node"},
    "cloudflare_tunnel": {"enabled", "deployment", "ingress_network",
                          "token_file"},
    "updates": {"enabled", "security_only", "automatic_reboot", "schedule"},
    "trivy": {"enabled", "scan_host", "scan_images", "scan_all_local_images",
              "parallel", "severity", "include_unfixed", "db_max_age_hours",
              "image_schedule", "host_schedule", "timeout_seconds",
              "memory_high", "memory_max", "cpu_quota"},
    "lynis": {"enabled", "schedule"},
    "posture": {"interval_minutes"},
    "crowdsec": {"enabled", "firewall_bouncer"},
    "monitoring": {"alloy_enabled", "loki_url", "prometheus_remote_write_url",
                   "node_exporter_enabled", "cadvisor_enabled"},
    "alerts": {"provider", "notify_new", "notify_resolved",
               "notify_scan_failure", "reminder_hours"},
    "retention": {"report_days", "max_report_bytes", "max_pending_events"},
}

ALLOWED_SCALARS = {
    "network_profile", "resource_profile", "timezone",
}


def _reject_unknown_keys(fortlet_cfg: dict[str, Any]) -> None:
    for key, value in fortlet_cfg.items():
        if key in ALLOWED_SCALARS:
            continue
        allowed = ALLOWED_COMPONENT_KEYS.get(key)
        if allowed is None:
            raise ConfigError(
                f"Unknown fortlet key {key!r}; unknown keys are rejected "
                "before mutation"
            )
        if isinstance(value, dict):
            for sub in value:
                if sub not in allowed:
                    raise ConfigError(
                        f"Unknown fortlet.{key}.{sub!r} key; rejected before "
                        "mutation"
                    )


def enforce_invariants(cfg: dict[str, Any], partial: bool = False) -> None:
    """Invariants, enforced after merge, before mutation.

    partial=True validates a mergeable preset layer without requiring both
    profile values; the final merged config must be validated with
    partial=False before any mutation.
    """
    f = cfg.get("fortlet")
    if not isinstance(f, dict):
        raise ConfigError("config must contain a 'fortlet' mapping")

    _reject_unknown_keys(f)
    _enforce_component_invariants(f)
    if not partial:
        _enforce_profile_invariants(f)

def _enforce_component_invariants(f: dict[str, Any]) -> None:
    """Invariant checks that do not require both profile values."""
    ssh = f.get("ssh", {})
    if ssh.get("public_source_policy") == "allowlist":
        cidrs = ssh.get("allowed_cidrs") or []
        if not cidrs:
            raise ConfigError(
                "ssh.public_source_policy=allowlist requires nonempty "
                "ssh.allowed_cidrs; no silent broadening"
            )
    # any_key_authenticated means broad source; allowed_cidrs must not leak.
    if ssh.get("public_source_policy") == "any_key_authenticated" and ssh.get(
            "allowed_cidrs"):
        raise ConfigError(
            "ssh.allowed_cidrs set while public_source_policy="
            "any_key_authenticated; choose allowlist or empty cidrs"
        )
    validate_cidrs(ssh.get("allowed_cidrs") or [], "ssh.allowed_cidrs")

    firewall = f.get("firewall", {})
    for ports_key in ("public_tcp_ports", "public_udp_ports"):
        for port in firewall.get(ports_key) or []:
            if not isinstance(port, int) or not 1 <= port <= 65535:
                raise ConfigError(f"{ports_key}: invalid port {port!r}")

    docker = f.get("docker", {})
    if docker.get("enabled") and docker.get("firewall_backend") != "iptables":
        raise ConfigError(
            f"unsupported docker.firewall_backend "
            f"{docker.get('firewall_backend')!r}; v1 supports iptables only "
            "(fail closed on nftables native)"
        )
    if docker.get("enabled") and docker.get("enforce_firewall", True) is False:
        raise ConfigError(
            "docker.enforce_firewall=false would publish unfiltered ports; "
            "disabling enforcement is rejected"
        )

    alerts = f.get("alerts", {})
    provider = alerts.get("provider")
    if provider is not None and provider not in VALID_ALERT_PROVIDERS:
        raise ConfigError(f"invalid alerts.provider {alerts.get('provider')!r}")

    trivy = f.get("trivy", {})
    for sev in trivy.get("severity") or ["HIGH", "CRITICAL"]:
        if sev not in VALID_SEVERITIES:
            raise ConfigError(f"invalid trivy severity {sev!r}")


def _enforce_profile_invariants(f: dict[str, Any]) -> None:
    """Invariants that require a complete (non-partial) configuration."""
    profile = f.get("network_profile")
    if profile not in VALID_NETWORK_PROFILES:
        raise ConfigError(f"invalid network_profile {profile!r}")
    if f.get("resource_profile") not in VALID_RESOURCE_PROFILES:
        raise ConfigError(
            f"invalid resource_profile {f.get('resource_profile')!r}"
        )

    firewall = f.get("firewall", {})
    if profile == "home-server":
        ports = firewall.get("public_tcp_ports") or []
        if ports:
            raise ConfigError(
                "home-server profile rejects firewall.public_tcp_ports; "
                "home services are never exposed on physical interfaces"
            )
        for key in ("tailscale", "cloudflare_tunnel"):
            comp = f.get(key, {})
            if not comp.get("enabled"):
                raise ConfigError(
                    f"home-server profile requires {key}.enabled=true; "
                    "completed home deployments cannot disable private "
                    "access prerequisites"
                )
        docker = f.get("docker", {})
        if docker.get("allowed_published_ports"):
            raise ConfigError(
                "home-server profile rejects docker.allowed_published_ports; "
                "no external/LAN published ports"
            )
        if firewall.get("allow_direct_lan_services"):
            raise ConfigError(
                "home-server profile rejects allow_direct_lan_services"
            )
        if f.get("tailscale", {}).get("use_tailscale_ssh"):
            raise ConfigError(
                "Tailscale SSH (the distinct auth feature) is disabled by "
                "design; explicit use_tailscale_ssh=true is rejected"
            )
        if f.get("tailscale", {}).get("advertise_exit_node"):
            raise ConfigError("home-server profile rejects advertise_exit_node")
        if f.get("tailscale", {}).get("advertise_routes"):
            raise ConfigError("home-server profile rejects advertise_routes")


def read_yaml(path: str) -> dict[str, Any]:
    """Minimal PyYAML-free loader for the flat Fortlet config subset.

    The controller requirements install full PyYAML via ansible-core; use it
    when importable and fall back to a strict subset parser otherwise.
    """
    try:
        import yaml  # type: ignore

        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except ImportError:
        data = _parse_subset(open(path, encoding="utf-8").read())  # noqa: SIM115
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top-level YAML must be a mapping")
    return data


def _parse_subset(text: str) -> dict[str, Any]:  # pragma: no cover
    """Tiny indentation-based YAML subset for environments w/o PyYAML."""
    result: dict[str, Any] = {}
    stack: list[tuple[int, dict[str, Any]]] = [(-1, result)]
    for raw in text.splitlines():
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped or stripped.strip() in {"---", "..."}:
            continue
        key, _, value = stripped.strip().partition(":")
        value = value.strip()
        indent = len(stripped) - len(stripped.lstrip())
        while indent <= stack[-1][0] and len(stack) > 1:
            stack.pop()
        parent = stack[-1][1]
        if value == "":
            node: dict[str, Any] = {}
            parent[key] = node
            stack.append((indent, node))
        else:
            parent[key] = _parse_scalar(value)
    return result


def _parse_scalar(value: str) -> Any:  # pragma: no cover
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        items = [i.strip() for i in inner.split(",") if i.strip()]
        return [_parse_scalar(i) for i in items]
    if value.startswith(("'", '"')) and value.endswith(("'", '"')):
        return value[1:-1]
    if value in ("true", "True"):
        return True
    if value in ("false", "False"):
        return False
    try:
        return int(value)
    except ValueError:
        return value


def _validate_schema(cfg: dict[str, Any], schema_dir: str) -> None:
    if not _HAVE_JSONSCHEMA:
        return
    schema_path = os.path.join(schema_dir, "config.schema.json")
    with open(schema_path, encoding="utf-8") as fh:
        schema = json.load(fh)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(cfg), key=lambda e: list(e.path))
    if errors:
        details = "; ".join(
            f"{list(e.path) or ['<root>']}: {e.message}" for e in errors[:5]
        )
        raise ConfigError(f"schema validation failed: {details}")


def build_config(
    role_defaults: dict[str, Any] | None = None,
    resource_preset: dict[str, Any] | None = None,
    network_preset: dict[str, Any] | None = None,
    group_vars: dict[str, Any] | None = None,
    host_vars: dict[str, Any] | None = None,
    extra_vars: dict[str, Any] | None = None,
    schema_dir: str | None = None,
) -> dict[str, Any]:
    """Full pipeline: merge, schema-validate, enforce invariants."""
    merged: dict[str, Any] = {}
    for layer in (role_defaults, resource_preset, network_preset,
                  group_vars, host_vars, extra_vars):
        if layer:
            merged = deep_merge(merged, layer)
    if not merged:
        raise ConfigError("empty configuration")
    _validate_schema(merged, schema_dir or SCHEMA_DIR_DEFAULT)
    enforce_invariants(merged)
    return merged


def load_profile(path: str) -> dict[str, Any]:
    """Load a preset layer (partial); use build_config for final configs."""
    cfg = read_yaml(path)
    _validate_schema(cfg, SCHEMA_DIR_DEFAULT)
    enforce_invariants(cfg, partial=True)
    return cfg


def load_all_presets(profiles_dir: str) -> dict[str, dict[str, Any]]:
    presets: dict[str, dict[str, Any]] = {}
    if not os.path.isdir(profiles_dir):
        return presets
    for name in sorted(os.listdir(profiles_dir)):
        if not name.endswith(".yml"):
            continue
        presets[name.removesuffix(".yml")] = load_profile(
            os.path.join(profiles_dir, name)
        )
    return presets


def main() -> int:
    """CLI: validate and render the effective config for a host.

    Exit codes: 0 valid; 1 rejected before mutation.
    Usage: fortlet_config.py <merged-config.yml> [schema_dir]
    """
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    path = sys.argv[1]
    schema_dir = sys.argv[2] if len(sys.argv) > 2 else SCHEMA_DIR_DEFAULT
    try:
        cfg = read_yaml(path)
        _validate_schema(cfg, schema_dir)
        enforce_invariants(cfg)
    except ConfigError as exc:
        print(f"REJECTED (no changes applied): {exc}", file=sys.stderr)
        return 1
    print(json.dumps(cfg, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
