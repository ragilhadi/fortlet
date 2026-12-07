"""Unit tests: deterministic merge, validation, profile invariants.

These tests encode the phase-1 exit criterion: invalid profiles are rejected
BEFORE mutation. Real-secret literals are never used; documentation-only
addresses (203.0.113.0/24, 2001:db8::/32) only.
"""
import json
import os

import pytest

import fortlet_config as fc

SCRIPTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts")
)


def base_home(network="home-server"):
    return {
        "fortlet": {
            "network_profile": network,
            "resource_profile": "standard",
            "tailscale": {"enabled": True, "use_tailscale_ssh": False},
            "cloudflare_tunnel": {"enabled": True},
            "firewall": {"public_tcp_ports": [], "public_udp_ports": []},
            "docker": {"enabled": True, "firewall_backend": "iptables",
                       "enforce_firewall": True,
                       "allowed_published_ports": []},
        }
    }


def base_public():
    return {
        "fortlet": {
            "network_profile": "public-vm",
            "resource_profile": "standard",
            "firewall": {"public_tcp_ports": [443], "public_udp_ports": []},
            "ssh": {"public_source_policy": "any_key_authenticated",
                    "allowed_cidrs": []},
            "docker": {"enabled": True, "firewall_backend": "iptables",
                       "enforce_firewall": True,
                       "allowed_published_ports": [443]},
        }
    }


class TestDeepMerge:
    def test_recurse_dict_merge_deterministic(self):
        a = {"x": {"a": 1, "b": 2}, "y": [1, 2]}
        b = {"x": {"b": 3, "c": 4}}
        assert fc.deep_merge(a, b) == {"x": {"a": 1, "b": 3, "c": 4}, "y": [1, 2]}

    def test_lists_replace_never_append(self):
        assert fc.deep_merge({"l": [1, 2]}, {"l": [9]}) == {"l": [9]}
        assert fc.deep_merge({"l": [1, 2]}, {"l": []}) == {"l": []}

    def test_override_type_replaces(self):
        assert fc.deep_merge({"x": {"a": 1}}, {"x": 5}) == {"x": 5}

    def test_override_wins_on_scalar(self):
        assert fc.deep_merge({"x": 1}, {"x": 2}) == {"x": 2}


class TestSchemaValidation:
    def test_unknown_top_key_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["bogus_key"] = 1
        with pytest.raises(fc.ConfigError, match="Unknown"):
            fc.enforce_invariants(cfg)

    def test_invalid_profile_rejected(self):
        with pytest.raises(fc.ConfigError, match="network_profile"):
            fc.enforce_invariants({"fortlet": {"network_profile": "chaos",
                                               "resource_profile": "standard"}})

    def test_invalid_resource_profile_rejected(self):
        with pytest.raises(fc.ConfigError, match="resource_profile"):
            fc.enforce_invariants({"fortlet": {"network_profile": "public-vm",
                                               "resource_profile": "mega"}})

    def test_bad_alert_provider_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["alerts"] = {"provider": "pagerduty"}
        with pytest.raises(fc.ConfigError, match="alerts.provider"):
            fc.enforce_invariants(cfg)

    def test_bad_port_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["firewall"]["public_tcp_ports"] = [443, 70000]
        with pytest.raises(fc.ConfigError, match="invalid port"):
            fc.enforce_invariants(cfg)

    def test_bad_cidr_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["ssh"] = {"public_source_policy": "allowlist",
                                 "allowed_cidrs": ["999.10.0.0/24"]}
        with pytest.raises(fc.ConfigError, match="invalid CIDR"):
            fc.enforce_invariants(cfg)

    def test_ipv6_cidr_accepted(self):
        cfg = base_public()
        cfg["fortlet"]["ssh"] = {"public_source_policy": "allowlist",
                                 "allowed_cidrs": ["2001:db8::/32"]}
        fc.enforce_invariants(cfg)


class TestSshInvariants:
    def test_allowlist_without_cidrs_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["ssh"] = {"public_source_policy": "allowlist",
                                 "allowed_cidrs": []}
        with pytest.raises(fc.ConfigError, match="allowlist"):
            fc.enforce_invariants(cfg)

    def test_no_silent_broadening_of_cidrs(self):
        # any_key_authenticated with configured CIDRs is ambiguous; reject.
        cfg = base_public()
        cfg["fortlet"]["ssh"] = {"public_source_policy": "any_key_authenticated",
                                 "allowed_cidrs": ["203.0.113.0/24"]}
        with pytest.raises(fc.ConfigError, match="allowed_cidrs"):
            fc.enforce_invariants(cfg)


class TestHomeInvariants:
    def test_home_with_public_port_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["firewall"]["public_tcp_ports"] = [443]
        with pytest.raises(fc.ConfigError, match="public_tcp_ports"):
            fc.enforce_invariants(cfg)

    def test_home_with_published_docker_port_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["docker"]["allowed_published_ports"] = [8080]
        with pytest.raises(fc.ConfigError, match="allowed_published_ports"):
            fc.enforce_invariants(cfg)

    def test_home_without_tailscale_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["tailscale"]["enabled"] = False
        with pytest.raises(fc.ConfigError, match="tailscale"):
            fc.enforce_invariants(cfg)

    def test_home_without_tunnel_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["cloudflare_tunnel"]["enabled"] = False
        with pytest.raises(fc.ConfigError, match="cloudflare_tunnel"):
            fc.enforce_invariants(cfg)

    def test_tailscale_ssh_feature_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["tailscale"]["use_tailscale_ssh"] = True
        with pytest.raises(fc.ConfigError, match="Tailscale SSH"):
            fc.enforce_invariants(cfg)

    def test_home_lan_services_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["firewall"]["allow_direct_lan_services"] = True
        with pytest.raises(fc.ConfigError, match="allow_direct_lan_services"):
            fc.enforce_invariants(cfg)

    def test_home_exit_node_advertising_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["tailscale"]["advertise_exit_node"] = True
        with pytest.raises(fc.ConfigError, match="advertise_exit_node"):
            fc.enforce_invariants(cfg)

    def test_home_subnet_routes_rejected(self):
        cfg = base_home()
        cfg["fortlet"]["tailscale"]["advertise_routes"] = ["10.0.0.0/24"]
        with pytest.raises(fc.ConfigError, match="advertise_routes"):
            fc.enforce_invariants(cfg)


class TestDockerInvariants:
    def test_unsupported_backend_fail_closed(self):
        cfg = base_public()
        cfg["fortlet"]["docker"]["firewall_backend"] = "nftables"
        with pytest.raises(fc.ConfigError, match="iptables only"):
            fc.enforce_invariants(cfg)

    def test_enforce_firewall_false_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["docker"]["enforce_firewall"] = False
        with pytest.raises(fc.ConfigError, match="enforce_firewall"):
            fc.enforce_invariants(cfg)


class TestBuildConfigPipeline:
    def test_precedence_order(self):
        cfg = fc.build_config(
            role_defaults={"fortlet": {"network_profile": "public-vm",
                                       "timezone": "UTC",
                                       "ssh": {"port": 22}}},
            resource_preset={"fortlet": {"resource_profile": "standard"}},
            network_preset={"fortlet": {"timezone": "Asia/Jakarta"}},
            group_vars={"fortlet": {"admin": {"username": "ubuntu"}}},
            host_vars={"fortlet": {"ssh": {"port": 2222}}},
            extra_vars={"fortlet": {"timezone": "Europe/Berlin"}},
        )
        f = cfg["fortlet"]
        assert f["network_profile"] == "public-vm"
        assert f["timezone"] == "Europe/Berlin"
        assert f["admin"]["username"] == "ubuntu"
        assert f["ssh"]["port"] == 2222

    def test_invalid_merged_profile_rejected_before_mutation(self):
        with pytest.raises(fc.ConfigError):
            fc.build_config(
                role_defaults=base_public(),
                host_vars={"fortlet": {"network_profile": "home-server"}},
            )

    def test_empty_config_rejected(self):
        with pytest.raises(fc.ConfigError, match="empty"):
            fc.build_config()

    def test_schema_enforces_additional_properties(self, tmp_path):
        cfg = base_public()
        cfg["fortlet"]["not_in_schema"] = True
        with pytest.raises(fc.ConfigError, match="schema validation"):
            fc.build_config(
                role_defaults=cfg,
                schema_dir=os.path.join(os.path.dirname(SCRIPTS_DIR),
                                        "schemas"),
            )

    def test_unknown_nested_key_rejected(self):
        cfg = base_public()
        cfg["fortlet"]["ssh"]["bogus"] = 1
        with pytest.raises(fc.ConfigError, match="Unknown"):
            fc.enforce_invariants(cfg)

    def test_full_schema_validation_passes(self):
        repo = os.path.abspath(os.path.join(SCRIPTS_DIR, ".."))
        cfg = fc.build_config(
            role_defaults=base_public(),
            group_vars={"fortlet": {"timezone": "Asia/Jakarta",
                                    "resource_profile": "standard"}},
            schema_dir=os.path.join(repo, "schemas"),
        )
        assert cfg["fortlet"]["network_profile"] == "public-vm"


class TestProfilePresetFiles:
    def test_all_presets_load_and_validate(self):
        repo = os.path.abspath(os.path.join(SCRIPTS_DIR, ".."))
        presets = fc.load_all_presets(os.path.join(repo, "profiles"))
        assert set(presets) == {"public-vm", "home-server",
                                "minimal", "standard", "home-rich"}
        for name, cfg in presets.items():
            assert name == cfg["fortlet"].get(
                "network_profile", cfg["fortlet"].get("resource_profile"))

    def test_home_invariant_stack(self):
        repo = os.path.abspath(os.path.join(SCRIPTS_DIR, ".."))
        home = json.loads(json.dumps(fc.load_profile(
            os.path.join(repo, "profiles", "home-server.yml"))))
        resources = fc.load_profile(
            os.path.join(repo, "profiles", "standard.yml"))
        merged = fc.deep_merge(resources, home)
        fc.enforce_invariants(merged)
        f = merged["fortlet"]
        assert f["tailscale"]["enabled"] is True
        assert f["cloudflare_tunnel"]["enabled"] is True
        assert f["firewall"]["public_tcp_ports"] == []
