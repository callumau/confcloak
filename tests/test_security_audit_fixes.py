"""Regression tests for Batch 1 and Batch 2 security/correctness fixes."""

from __future__ import annotations

import ipaddress
import json
import re
import struct
from pathlib import Path

import pytest
from typer.testing import CliRunner

import confcloak.cli as cli_module
import confcloak.crypto as crypto_module
from confcloak.audit import audit_files
from confcloak.cli import app
from confcloak.config import CloakConfig
from confcloak.crypto import (
    DEFAULT_KDF_PARAMS,
    FAST_TEST_KDF_PARAMS,
    VAULT_MAGIC,
)
from confcloak.ip_mapper import IPMapper
from confcloak.parsers import sanitize_files
from confcloak.restore import restore_text
from confcloak.vault import Vault, VaultError

runner = CliRunner()


def _vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(tmp_path / name, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)


def _env(**extra: str) -> dict[str, str]:
    values = {
        "CONFCLOAK_PASSPHRASE": "test-pass",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }
    values.update(extra)
    return values


def _sanitize(
    text: str,
    vault: Vault,
    *,
    vendor: str = "generic",
    profile: str = "balanced",
    filename: str = "cfg.conf",
) -> str:
    config = CloakConfig.from_profile(profile)
    sanitized, _vendors = sanitize_files(
        {filename: text}, vault, config, vendor=vendor
    )
    return sanitized[filename]


def _audit_findings(text: str, vault: Vault, config: CloakConfig) -> list:
    ip_state = vault.ip_state
    report = audit_files(
        {"cfg.conf": text},
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    return report.findings


def test_two_pass_forward_references_and_cross_file_resolution(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    files = {
        "a-branch.conf": (
            "interface GigabitEthernet0/0\n"
            " ip access-group SHARED_ACL in\n"
            " service-policy input SHARED_POLICY\n"
            " ip policy route-map SHARED_RMAP\n"
        ),
        "b-core.conf": (
            "ip access-list extended SHARED_ACL\n"
            " permit ip any any\n"
            "route-map SHARED_RMAP permit 10\n"
            "policy-map SHARED_POLICY\n"
            " class class-default\n"
        ),
    }
    sanitized, _vendors = sanitize_files(files, vault, config, vendor="cisco_ios")
    combined = "\n".join(sanitized.values())
    for raw in ("SHARED_ACL", "SHARED_POLICY", "SHARED_RMAP"):
        assert raw not in combined
    acl_tokens = set(re.findall(r"\bPOL_\d{4}\b", combined))
    assert len(acl_tokens) >= 3
    # The earlier branch file must use the same placeholders as the later definitions.
    for token in re.findall(r"\bPOL_\d{4}\b", sanitized["a-branch.conf"]):
        assert token in sanitized["b-core.conf"]
    restored = {
        name: restore_text(text, vault).text
        for name, text in sanitized.items()
    }
    restored_combined = "\n".join(restored.values())
    for raw in ("SHARED_ACL", "SHARED_POLICY", "SHARED_RMAP"):
        assert raw in restored_combined


def test_ios_additional_reference_rules(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "crypto pki trustpoint TP-CUSTOM\n"
        "crypto ikev2 keyring KR-CUSTOM\n"
        "crypto ikev2 profile PROFILE-CUSTOM\n"
        "crypto ipsec transform-set TS-CUSTOM esp-aes\n"
        "aaa group server tacacs+ AAA-CUSTOM\n"
        "tacacs server TAC-CUSTOM\n"
        "ip route vrf VRF-CUSTOM 0.0.0.0 0.0.0.0 10.0.0.1\n"
        "router ospf 1 vrf VRF-OSPF\n"
        " group-object GRP-CUSTOM\n"
        " network-object object NET-CUSTOM\n"
        " access-class ACL-CUSTOM in\n"
    )
    output = _sanitize(text, vault, vendor="cisco_ios")
    for raw in (
        "TP-CUSTOM",
        "KR-CUSTOM",
        "PROFILE-CUSTOM",
        "TS-CUSTOM",
        "AAA-CUSTOM",
        "TAC-CUSTOM",
        "VRF-CUSTOM",
        "VRF-OSPF",
        "GRP-CUSTOM",
        "NET-CUSTOM",
        "ACL-CUSTOM",
    ):
        assert raw not in output, raw
    assert "OBJ_" in output
    assert "VRF_" in output
    assert "POL_" in output


def test_huawei_multiline_header_banner_redaction(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "sysname hw-banner-fw\n"
        "header login information %\n"
        "Welcome to Secret Finance Firewall\n"
        "Authorized staff only\n"
        "%\n"
        "interface GigabitEthernet0/0/0\n"
    )
    output = _sanitize(text, vault, vendor="huawei")
    assert "Secret Finance Firewall" not in output
    assert "Authorized staff only" not in output
    assert output.count("BANNER_") == 1
    assert "interface " in output
    assert "GigabitEthernet0/0/0" in output

    preserve_vault = _vault(tmp_path, "preserve.vault")
    config = CloakConfig.from_profile("balanced")
    config.redact_banners = False
    sanitized, _vendors = sanitize_files(
        {"hw.cfg": text}, preserve_vault, config, vendor="huawei"
    )
    assert "Welcome to Secret Finance Firewall" in sanitized["hw.cfg"]
    assert "Authorized staff only" in sanitized["hw.cfg"]


def test_test_kdf_env_is_ignored_when_default_is_not_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli_module, "DEFAULT_KDF_PARAMS", DEFAULT_KDF_PARAMS)
    monkeypatch.setattr(
        crypto_module, "hash_secret_raw", lambda *args, **kwargs: b"\0" * 32
    )
    env = _env(CONFCLOAK_TEST_KDF="1")
    result = runner.invoke(
        app, ["init", "--dir", str(tmp_path / "vaultdir")], env=env
    )
    assert result.exit_code == 0, result.output
    blob = (tmp_path / "vaultdir" / ".confcloak.vault").read_bytes()
    offset = len(VAULT_MAGIC)
    (header_len,) = struct.unpack(">I", blob[offset : offset + 4])
    header = json.loads(blob[offset + 4 : offset + 4 + header_len])
    assert header["kdf_params"] == DEFAULT_KDF_PARAMS
    assert header["kdf_params"] != FAST_TEST_KDF_PARAMS


def test_empty_passphrase_rejected_everywhere(tmp_path: Path) -> None:
    with pytest.raises(VaultError):
        Vault.create(
            tmp_path / "empty.vault", "", kdf_params=FAST_TEST_KDF_PARAMS
        )
    vault = _vault(tmp_path)
    with pytest.raises(VaultError):
        vault.rotate_passphrase("")
    result = runner.invoke(
        app,
        ["init", "--dir", str(tmp_path / "cli-vault")],
        env=_env(CONFCLOAK_PASSPHRASE=""),
    )
    assert result.exit_code != 0
    assert not (tmp_path / "cli-vault" / ".confcloak.vault").exists()


def test_vault_open_rejects_symlinked_path(tmp_path: Path) -> None:
    real_vault = tmp_path / "real.vault"
    Vault.create(real_vault, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    link = tmp_path / "link.vault"
    link.symlink_to(real_vault)
    with pytest.raises(VaultError):
        Vault.open(link, "test-pass")


def test_xml_secret_attribute_with_gt_and_ip_attribute_topology(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    xml = (
        "<config>\n"
        '  <Password value="secret>value"/>\n'
        '  <Interface ip="10.0.0.5"/>\n'
        "</config>\n"
    )
    output = _sanitize(xml, vault, vendor="generic")
    assert "secret>value" not in output
    assert "REDACTED_SECRET_" in output
    assert "10.0.0.5" not in output
    reverse_ips = vault.ip_state.get("reverse_ips", {})
    synthetic = [
        syn for syn, real in reverse_ips.items() if real == "10.0.0.5"
    ]
    assert synthetic
    assert synthetic[0] in output
    assert _audit_findings(output, vault, config) == []


def test_fortigate_vdom_uuid_and_append(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "config system vdom\n"
        '    edit "vdom-a"\n'
        "    next\n"
        "end\n"
        "config firewall policy\n"
        "    edit 1\n"
        '        set src-vdom "vdom-a"\n'
        '        set dst-vdom "vdom-b"\n'
        "        set uuid 123e4567-e89b-12d3-a456-426614174000\n"
        "        set av-profile custom-av\n"
        "        set schedule always\n"
        "        append member \"CORP_NET\"\n"
        "    next\n"
        "end\n"
    )
    output = _sanitize(text, vault, vendor="fortigate")
    for raw in ("vdom-a", "vdom-b", "123e4567-e89b-12d3-a456-426614174000", "custom-av"):
        assert raw not in output, raw
    assert "VDOM_" in output
    assert "OBJ_" in output
    assert "set schedule always" in output
    assert re.search(r'append member "OBJ_\d{4}"', output)
    assert "REDACTED_SECRET_" not in output
    restored = restore_text(output, vault).text
    assert "123e4567-e89b-12d3-a456-426614174000" in restored
    assert "vdom-a" in restored
    assert "CORP_NET" in restored


def test_ios_multi_secret_line_banner_etx_and_interface_config(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    text = (
        "username netadmin password SecretOne privilege 15 password SecretTwo\n"
        "banner motd ^C\n"
        "BannerSecretLine\n"
        "SecondBannerLine\x03\n"
        "hostname after-banner-router\n"
    )
    output = _sanitize(text, vault, vendor="cisco_ios")
    for raw in ("SecretOne", "SecretTwo", "BannerSecretLine", "SecondBannerLine"):
        assert raw not in output, raw
    assert output.count("REDACTED_SECRET_") >= 2
    assert "BANNER_" in output
    assert "after-banner-router" not in output
    assert "HOST_" in output

    iface_vault = _vault(tmp_path, "iface.vault")
    iface_text = (
        "interface GigabitEthernet0/0\n"
        " source-interface Loopback0\n"
        " management-access inside\n"
        " route outside 0.0.0.0 0.0.0.0 10.0.0.1\n"
    )
    iface_output = _sanitize(iface_text, iface_vault, vendor="cisco_ios")
    for token in (
        "GigabitEthernet0/0",
        "Loopback0",
        "management-access inside",
        "route outside",
    ):
        assert token in iface_output
    assert "IFACE_" not in iface_output
    assert iface_vault.stats().get("IFACE", 0) == 0


def test_brace_respects_redact_interface_names_false(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    text = (
        "interfaces {\n"
        "    ge-0/0/0 {\n"
        '        description "WAN";\n'
        "    }\n"
        "    interface ge-0/0/1;\n"
        "    port p1;\n"
        "}\n"
    )
    output = _sanitize(text, vault, vendor="juniper")
    assert "ge-0/0/0" in output
    assert "ge-0/0/1" in output
    assert "p1" in output
    assert "IFACE_" not in output
    assert vault.stats().get("IFACE", 0) == 0


def test_ip_mapper_slash8_host_and_cgnat_private_pool(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("interface 10.50.10.1/8\n")
    mapper.finalize_allocations()
    mapped_iface = mapper.map_ipv4_cidr("10.50.10.1/8")
    mapped_ip = ipaddress.IPv4Interface(mapped_iface).ip
    real_to_syn = {
        entry["real"]: ipaddress.IPv4Network(entry["syn"])
        for entry in vault.ip_state["ipv4_networks"]
    }
    assert "10.0.0.0/8" in real_to_syn
    assert mapped_ip in real_to_syn["10.0.0.0/8"]
    assert restore_text(mapped_iface, vault).text == "10.50.10.1/8"

    cgnat_vault = _vault(tmp_path, "cgnat.vault")
    cgnat_mapper = IPMapper(cgnat_vault, mode="topology")
    cgnat_mapper.collect_from_text("host 100.64.1.1\n")
    cgnat_mapper.finalize_allocations()
    syn = ipaddress.IPv4Address(cgnat_mapper.map_ipv4("100.64.1.1"))
    assert str(syn) != "100.64.1.1"
    assert syn in ipaddress.IPv4Network("100.64.0.0/10") or syn in ipaddress.IPv4Network(
        "240.0.0.0/5"
    )
    assert syn not in ipaddress.IPv4Network("198.18.0.0/15")


def test_preexisting_vlan_placeholder_does_not_collide_on_restore(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path)
    text = (
        "config system interface\n"
        '    edit "port1"\n'
        "        set vlanid 100\n"
        '        set vlan-name "VLAN_0001"\n'
        "    next\n"
        '    edit "port2"\n'
        "        set vlanid 200\n"
        '        set vlan-name "REAL_CORP_VLAN"\n'
        "    next\n"
        "end\n"
    )
    output = _sanitize(text, vault, vendor="fortigate")
    assert "REAL_CORP_VLAN" not in output
    restored = restore_text(output, vault).text
    assert '"VLAN_0001"' in restored
    assert '"REAL_CORP_VLAN"' in restored
    assert restored.count('"REAL_CORP_VLAN"') == 1


def test_uppercase_expanded_ipv6_restores_cleanly(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    vault.ip_state["reverse_ips"] = {
        "2001:db8:abcd::1": "2001:4860:4860::8888",
    }
    vault.ip_state["reverse_cidrs"] = {
        "2001:db8:abcd::/48": "2606:4700:10::/48",
    }
    result = restore_text(
        "host 2001:0DB8:ABCD:0000:0000:0000:0000:0001\n"
        "net 2001:0DB8:ABCD:0000:0000:0000:0000:0000/48\n",
        vault,
    )
    assert "2001:4860:4860::8888" in result.text
    assert "2606:4700:10::/48" in result.text
    assert result.unknown_placeholders == []


def test_mikrotik_unquoted_multiline_comment_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = (
        "/ip firewall filter\n"
        "add chain=forward comment=ACME Finance Core disabled=no action=drop\n"
    )
    output = _sanitize(text, vault, vendor="mikrotik")
    for word in ("ACME", "Finance", "Core"):
        assert word not in output
    assert re.search(r"comment=DESC_\d{4}", output)
    assert "disabled=no" in output
    assert _audit_findings(output, vault, config) == []


def test_cli_warnings_for_config_no_strict_and_non_utf8(tmp_path: Path) -> None:
    env = _env()
    vault_dir = tmp_path / "vaultdir"
    vault_dir.mkdir()
    Vault.create(
        vault_dir / ".confcloak.vault",
        "test-pass",
        kdf_params=FAST_TEST_KDF_PARAMS,
    )
    config = CloakConfig.from_profile("balanced")
    config.force_redact_patterns = [r"CUSTOM_\d{4}"]
    config_path = vault_dir / ".confcloak.json"
    config.to_json_file(config_path)

    source = tmp_path / "device.conf"
    source.write_text("hostname device-01\nopaque CUSTOM_1234\n", encoding="utf-8")
    out_path = tmp_path / "out.conf"
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_dir / ".confcloak.vault"),
            "--no-strict",
            "-o",
            str(out_path),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert "Loaded config:" in result.output
    assert str(config_path) in result.output
    assert "Audit findings" in result.output
    assert "force_redact_pattern" in result.output

    input_dir = tmp_path / "inputs"
    input_dir.mkdir()
    (input_dir / "valid.conf").write_text("hostname valid-01\n", encoding="utf-8")
    (input_dir / "binary.conf").write_bytes(b"\xff\xfeabc")
    out_dir = tmp_path / "sanitized"
    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_dir / ".confcloak.vault"),
            "-o",
            str(out_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert "skipping unreadable or non-UTF-8 file" in result.output
    assert "binary.conf" in result.output


# ---------------------------------------------------------------------------
# Regression tests for the independent cyber review findings (1-8).
# ---------------------------------------------------------------------------
def test_unclosed_xml_metadata_and_cdata_stripped_and_audited(
    tmp_path: Path,
) -> None:
    from confcloak.audit import audit_text

    config = CloakConfig.from_profile("balanced")
    raw_cases = [
        "<config><Password>hidden1</Password><!-- unclosed comment\n",
        "<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file:///etc/passwd\">\n",
        "<?xml version=\"1.0\" encoding=\"utf-8\"\n",
        "<config><Password><![CDATA[SuperSecretCdata\n",
        "<config><Description><![CDATA[Customer Desc\n",
    ]
    for index, raw in enumerate(raw_cases):
        findings = audit_text(raw, "x.xml", config)
        assert any(
            finding.severity == "HIGH"
            and finding.category == "unredacted_xml_metadata"
            for finding in findings
        ), raw
        vault = _vault(tmp_path, f"xml{index}.vault")
        output = _sanitize(raw, vault, vendor="generic")
        for marker in ("hidden1", "SuperSecretCdata", "Customer Desc", "<!--",
                       "<!DOCTYPE", "<!ENTITY", "<?xml"):
            assert marker not in output, (raw, marker, output)

    secret_vault = _vault(tmp_path, "xml-secret-cdata.vault")
    secret_output = _sanitize(
        "<config><Password><![CDATA[SuperSecretCdata\n",
        secret_vault,
        vendor="generic",
    )
    assert "REDACTED_SECRET_" in secret_output

    desc_vault = _vault(tmp_path, "xml-desc-cdata.vault")
    desc_output = _sanitize(
        "<config><Description><![CDATA[Customer Desc\n",
        desc_vault,
        vendor="generic",
    )
    assert "DESC_" in desc_output

    attr_vault = _vault(tmp_path, "xml-malformed-attr.vault")
    attr_output = _sanitize(
        '<config><Password value="sec>ret"/><broken\n',
        attr_vault,
        vendor="generic",
    )
    assert "sec>ret" not in attr_output
    assert "REDACTED_SECRET_" in attr_output


def test_ios_secret_keyword_value_and_trailing_token_preservation(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path, "ios-secret.vault")
    output = _sanitize(
        "username alice password secret autocommand x\n",
        vault,
        vendor="cisco_ios",
    )
    assert (
        "username USER_0001 password REDACTED_SECRET_0001 autocommand x"
        in output
    )

    multi_vault = _vault(tmp_path, "ios-multi-secret.vault")
    multi_output = _sanitize(
        "username alice key MyKey1 timeout 30 secret MySecret2\n",
        multi_vault,
        vendor="cisco_ios",
    )
    assert "MyKey1" not in multi_output
    assert "MySecret2" not in multi_output
    assert multi_output.count("REDACTED_SECRET_") == 2
    assert "timeout 30" in multi_output


def test_placeholder_reservation_prevents_order_independent_collision(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path, "collision.vault")
    text = (
        "config system interface\n"
        '    edit "port1"\n'
        "        set vlanid 100\n"
        '        set vlan-name "REAL_CORP"\n'
        "    next\n"
        '    edit "port2"\n'
        "        set vlanid 200\n"
        '        set vlan-name "VLAN_0001"\n'
        "    next\n"
        "end\n"
    )
    output = _sanitize(text, vault, vendor="fortigate")
    assert "REAL_CORP" not in output
    assert "VLAN_0001" not in output
    real_to_placeholder = {
        entry["real"]: entry["placeholder"]
        for entry in vault.entries.values()
        if entry.get("reversible") and entry.get("real") is not None
    }
    assert real_to_placeholder["REAL_CORP"] != "VLAN_0001"
    assert real_to_placeholder["VLAN_0001"] != "VLAN_0001"
    assert restore_text(output, vault).text == text


def test_harvest_phase_ignores_comments_and_descriptions(tmp_path: Path) -> None:
    vault = _vault(tmp_path, "f5-harvest.vault")
    f5_text = (
        "/* ltm virtual /Common/VS_CORP { } */\n"
        "sys global-settings {\n"
        "    hostname bigip-edge-01\n"
        "}\n"
        "ltm virtual /Common/REAL_VIP {\n"
        "    destination /Common/10.20.30.100:443\n"
        "}\n"
    )
    output = _sanitize(f5_text, vault, vendor="f5")
    assert "VS_CORP" not in output
    assert vault.stats().get("PART", 0) == 1
    assert any(
        entry.get("real") == "REAL_VIP"
        and entry.get("placeholder") == "OBJ_0001"
        for entry in vault.entries.values()
    )
    assert not any(
        entry.get("real") == "VS_CORP" for entry in vault.entries.values()
    )

    ios_vault = _vault(tmp_path, "ios-harvest.vault")
    ios_text = (
        "hostname r1\n"
        "interface GigabitEthernet0/0\n"
        " description ip access-group ACL_FROM_DESC in\n"
    )
    ios_output = _sanitize(ios_text, ios_vault, vendor="cisco_ios")
    assert "ACL_FROM_DESC" not in ios_output
    assert ios_vault.stats().get("POL", 0) == 0
    assert not any(
        entry.get("real") == "ACL_FROM_DESC"
        for entry in ios_vault.entries.values()
    )


def test_ip_cidr_overflow_fallback_prefix_containment(tmp_path: Path) -> None:
    v4_vault = _vault(tmp_path, "v4-overflow.vault")
    v4_vault.ip_state["ipv4_networks"] = [
        {"real": "10.50.10.0/24", "syn": "198.19.10.0/24"}
    ]
    v4_vault.ip_state["reverse_cidrs"] = {
        "198.19.10.0/24": "10.50.10.0/24"
    }
    v4_mapper = IPMapper(v4_vault, mode="topology")
    mapped_v4 = v4_mapper.map_ipv4_cidr("10.50.10.1/8")
    iface_v4 = ipaddress.IPv4Interface(mapped_v4)
    assert iface_v4.network == ipaddress.IPv4Network("198.19.10.0/24")

    v6_vault = _vault(tmp_path, "v6-overflow.vault")
    v6_vault.ip_state["ipv6_networks"] = [
        {"real": "2606:4700:10:1::/64", "syn": "2001:db8:ffff:1::/64"}
    ]
    v6_vault.ip_state["reverse_cidrs"] = {
        "2001:db8:ffff:1::/64": "2606:4700:10:1::/64"
    }
    v6_mapper = IPMapper(v6_vault, mode="topology")
    mapped_v6 = v6_mapper.map_ipv6_cidr("2606:4700:10:1::1/16")
    iface_v6 = ipaddress.IPv6Interface(mapped_v6)
    assert iface_v6.network == ipaddress.IPv6Network("2001:db8:ffff:1::/64")


def test_xml_secret_attr_audit_masks_only_redacted_attributes() -> None:
    from confcloak.audit import audit_text

    config = CloakConfig.from_profile("balanced")
    findings = audit_text(
        '<User password="REDACTED_SECRET_0001" '
        'description="password=PLAINTEXT"/>\n',
        "x.xml",
        config,
    )
    assert any(
        finding.severity == "CRITICAL"
        and finding.category == "unredacted_secret"
        for finding in findings
    )
    assert all("PLAINTEXT" not in finding.snippet for finding in findings)

    clean = audit_text(
        '<config><Password value="REDACTED_SECRET_0001"/>'
        '<Interface name="OBJ_0001"/></config>\n',
        "x.xml",
        config,
    )
    assert clean == []


def test_huawei_multiline_banner_preserves_newline_and_suffix(
    tmp_path: Path,
) -> None:
    plain_text = "header login information %\nWelcome\n%\n"
    plain_vault = _vault(tmp_path, "hw-plain.vault")
    plain_output = _sanitize(plain_text, plain_vault, vendor="huawei")
    assert "Welcome" not in plain_output
    assert "BANNER_" in plain_output
    assert restore_text(plain_output, plain_vault).text == plain_text

    suffix_text = "header login information %\nWelcome% trailing\n"
    suffix_vault = _vault(tmp_path, "hw-suffix.vault")
    suffix_output = _sanitize(suffix_text, suffix_vault, vendor="huawei")
    assert "Welcome" not in suffix_output
    assert "BANNER_" in suffix_output
    assert " trailing" in suffix_output
    assert restore_text(suffix_output, suffix_vault).text == suffix_text


def test_ip_mapper_zero_wildcard_mask_does_not_crash(tmp_path: Path) -> None:
    vault = _vault(tmp_path, "zero-mask.vault")
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text(
        "access-list 1 permit 10.0.0.0 0.0.0.0\n"
        "route 10.0.0.0/0.0.0.0\n"
    )
    mapper.finalize_allocations()
    assert "0.0.0.0/0" not in mapper._collected_v4
    assert all(
        network.prefixlen > 0 for network in mapper._collected_v4.values()
    )


# ---------------------------------------------------------------------------
# Second independent review: remaining edge cases (1-4).
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [
        "password secret\n",
        "password timeout\n",
        "password role\n",
        "set password timeout\n",
        "username alice password secret\n",
    ],
)
def test_audit_flags_keyword_valued_unredacted_secrets(line: str) -> None:
    from confcloak.audit import audit_text

    config = CloakConfig.from_profile("balanced")
    findings = audit_text(line, "cfg.conf", config)
    assert any(
        finding.severity == "CRITICAL"
        and finding.category == "unredacted_secret"
        for finding in findings
    ), findings


def test_vault_reuse_maps_input_literal_placeholder_instead_of_skipping(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path, "reuse.vault")
    run1 = (
        "config system interface\n"
        '    edit "port1"\n'
        '        set vlan-name "REAL_CORP"\n'
        "    next\n"
        "end\n"
    )
    output1 = _sanitize(run1, vault, vendor="fortigate")
    assert "VLAN_0001" in output1
    assert restore_text(output1, vault).text == run1

    run2 = (
        "config system interface\n"
        '    edit "port2"\n'
        '        set vlan-name "VLAN_0001"\n'
        "    next\n"
        "end\n"
    )
    output2 = _sanitize(run2, vault, vendor="fortigate")
    assert "VLAN_0002" in output2
    assert restore_text(output2, vault).text == run2


def test_audit_accepts_ios_username_subcommands_after_redacted_secret(
    tmp_path: Path,
) -> None:
    from confcloak.audit import audit_text

    config = CloakConfig.from_profile("balanced")
    vault = _vault(tmp_path, "ios-subcommands.vault")
    text = "username alice password secret autocommand x\n"
    output = _sanitize(text, vault, vendor="cisco_ios")
    assert (
        "username USER_0001 password REDACTED_SECRET_0001 autocommand x"
        in output
    )
    findings = audit_text(output, "cfg.conf", config)
    assert findings == []

    for trailing in (
        "autocommand x",
        "nopassword",
        "one-time",
        "rotary 5",
        "access-class ACL_1",
    ):
        line = f"username USER_0001 password REDACTED_SECRET_0001 {trailing}\n"
        sub_findings = audit_text(line, "cfg.conf", config)
        assert not any(
            finding.category == "unredacted_secret"
            for finding in sub_findings
        ), (trailing, sub_findings)


def test_audit_masks_secret_xml_tag_name_when_attr_redacted() -> None:
    from confcloak.audit import audit_text

    config = CloakConfig.from_profile("balanced")
    id_clean = audit_text(
        '<Password id="1" value="REDACTED_SECRET_0001" />\n',
        "x.xml",
        config,
    )
    assert id_clean == []

    owner_clean = audit_text(
        '<Password value="REDACTED_SECRET_0001" owner="DESC_0001" />\n',
        "x.xml",
        config,
    )
    assert owner_clean == []

    description_leak = audit_text(
        '<Password value="REDACTED_SECRET_0001" '
        'description="password=PLAINTEXT" />\n',
        "x.xml",
        config,
    )
    assert any(
        finding.severity == "CRITICAL"
        and finding.category == "unredacted_secret"
        for finding in description_leak
    )
    assert all("PLAINTEXT" not in finding.snippet for finding in description_leak)

    for mixed_line in (
        '<Password value="REDACTED_SECRET_0001" data="123456" />\n',
        '<Password value="REDACTED_SECRET_0001" data="PLAINTEXT" />\n',
    ):
        mixed_findings = audit_text(mixed_line, "x.xml", config)
        assert any(
            finding.severity == "CRITICAL"
            and finding.category == "unredacted_secret"
            for finding in mixed_findings
        ), (mixed_line, mixed_findings)
