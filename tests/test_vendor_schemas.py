"""Tests for the curated vendor schema catalog and independent review fixes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from confcloak.audit import audit_text
from confcloak.config import CloakConfig
from confcloak.crypto import FAST_TEST_KDF_PARAMS
from confcloak.parsers import sanitize_files
from confcloak.restore import restore_text
from confcloak.schemas import (
    VENDOR_SCHEMAS,
    VendorSchema,
    all_schema_safe_non_secrets,
    all_schema_secrets,
    load_vendor_schema,
)
from confcloak.secrets import (
    SAFE_KEY_LIKE_WORDS,
    SECRET_KEYWORDS,
    is_high_entropy_secret,
)
from confcloak.vault import Vault


def _vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(
        tmp_path / name, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS
    )


def _sanitize(
    text: str,
    vault: Vault,
    *,
    vendor: str = "generic",
    config: CloakConfig | None = None,
    filename: str = "cfg.conf",
) -> str:
    effective_config = config or CloakConfig.from_profile("balanced")
    sanitized, _vendors = sanitize_files(
        {filename: text}, vault, effective_config, vendor=vendor
    )
    return sanitized[filename]


def _audit_findings(
    text: str, config: CloakConfig, vault: Vault | None = None
) -> list:
    allowed_ips = None
    allowed_cidrs = None
    if vault is not None:
        ip_state = vault.ip_state
        allowed_ips = set(ip_state.get("reverse_ips", {}).keys())
        allowed_cidrs = set(ip_state.get("reverse_cidrs", {}).keys())
    return audit_text(
        text,
        "cfg.conf",
        config,
        allowed_synthetic_ips=allowed_ips,
        allowed_synthetic_cidrs=allowed_cidrs,
    )


# ---------------------------------------------------------------------------
# Part A: data-driven vendor schema catalog.
# ---------------------------------------------------------------------------
def test_load_all_vendor_schemas_and_union_helpers() -> None:
    for vendor in ("fortigate", "huawei", "cisco", "juniper", "paloalto", "f5"):
        schema = load_vendor_schema(vendor)
        assert isinstance(schema, VendorSchema)
        assert schema.vendor == vendor
        assert isinstance(schema.secrets, frozenset)
        assert isinstance(schema.safe_non_secrets, frozenset)
        assert isinstance(schema.identifiers, dict)
    assert load_vendor_schema("fortigate").identifier_category("dlp-profile") == "OBJ"
    assert set(VENDOR_SCHEMAS) == {
        "fortigate",
        "huawei",
        "cisco",
        "juniper",
        "paloalto",
        "f5",
    }
    assert all_schema_secrets() <= SECRET_KEYWORDS
    assert all_schema_safe_non_secrets() <= SAFE_KEY_LIKE_WORDS

    schema = load_vendor_schema("paloalto")
    assert schema.identifier_category("PANORAMA-SERVER") == "HOST"
    assert schema.identifier_category("Security-Profile-Group") == "OBJ"
    assert schema.identifier_category("not-a-real-key") is None


def test_schema_curation_requirements() -> None:
    expected_secrets = {
        "otp-seed",
        "kerberos-keytab",
        "bfd-auth-key",
        "isis-auth-key",
        "macsec-cak",
        "webhook-secret",
        "scep-challenge",
        "community-name",
        "webhook-token",
        "wpa-psk-hex",
    }
    assert expected_secrets <= all_schema_secrets()
    for forbidden_safe in (
        "device-registration-auth-key",
        "hash",
        "hash-key",
        "hash-seed",
    ):
        assert forbidden_safe not in all_schema_safe_non_secrets()
    assert "community-name" not in all_schema_safe_non_secrets()
    for forbidden_identifier in (
        "action",
        "name",
        "filter",
        "key",
        "host",
        "context",
        "from",
        "to",
        "source",
        "destination",
        "type",
        "mode",
        "status",
        "group",
        "policy",
        "rule",
        "address",
        "service",
        "interface",
        "vlan",
        "user",
    ):
        for vendor in VENDOR_SCHEMAS:
            schema = load_vendor_schema(vendor)
            assert schema.identifier_category(forbidden_identifier) is None


def test_schema_parameters_redacted_across_vendors(tmp_path: Path) -> None:
    config = CloakConfig.from_profile("balanced")

    fortigate = _sanitize(
        "config system global\n"
        "    set dlp-profile CORP-DLP\n"
        "    set ha-group HA-PRIMARY\n"
        "    set base-dn dc=corp\n"
        "    set idp-entity-id idp-entity-corp\n"
        "    set otp-seed OTP-SEED-VALUE\n"
        "    set webhook-secret WEBHOOK-SECRET-VALUE\n"
        "end\n",
        _vault(tmp_path, "fgt.vault"),
        vendor="fortigate",
    )
    for raw in (
        "CORP-DLP",
        "HA-PRIMARY",
        "dc=corp",
        "idp-entity-corp",
        "OTP-SEED-VALUE",
        "WEBHOOK-SECRET-VALUE",
    ):
        assert raw not in fortigate
    assert "OBJ_" in fortigate
    assert "FQDN_" in fortigate
    assert "REDACTED_SECRET_" in fortigate

    huawei = _sanitize(
        "idp-entity-id idp-entity-corp\n"
        "base-dn dc=corp\n"
        "kerberos-keytab KEYTAB-SECRET\n"
        "vlan-id 100\n",
        _vault(tmp_path, "hw.vault"),
        vendor="huawei",
    )
    for raw in ("idp-entity-corp", "dc=corp", "KEYTAB-SECRET", "100"):
        assert raw not in huawei
    assert "FQDN_" in huawei
    assert "REDACTED_SECRET_" in huawei

    cisco = _sanitize(
        "access-profile CORP-PROFILE\n"
        "bfd-auth-key BFD-SECRET\n"
        "isis-auth-key ISIS-SECRET\n"
        "macsec-cak MACSEC-SECRET\n"
        "webhook-secret WEBHOOK-SECRET\n",
        _vault(tmp_path, "ios.vault"),
        vendor="cisco_ios",
    )
    for raw in (
        "CORP-PROFILE",
        "BFD-SECRET",
        "ISIS-SECRET",
        "MACSEC-SECRET",
        "WEBHOOK-SECRET",
    ):
        assert raw not in cisco
    assert "OBJ_" in cisco
    assert cisco.count("REDACTED_SECRET_") >= 4

    juniper = _sanitize(
        "system {\n"
        "    base-dn dc=corp;\n"
        "    contact NetOps Team;\n"
        "}\n"
        "snmp {\n"
        "    community-name SNMP-SECRET;\n"
        "}\n",
        _vault(tmp_path, "jun.vault"),
        vendor="juniper",
    )
    for raw in ("dc=corp", "NetOps", "SNMP-SECRET"):
        assert raw not in juniper
    assert "FQDN_" in juniper
    assert "DESC_" in juniper
    assert "REDACTED_SECRET_" in juniper

    paloalto = _sanitize(
        "set deviceconfig system panorama-server PAN-HOST\n"
        "set profiles security-profile-group CORP-GROUP\n"
        "set deviceconfig system kerberos-keytab KEYTAB-SECRET\n"
        "set deviceconfig system scep-challenge CHALLENGE-SECRET\n"
        "set deviceconfig system snmp-setting community C1 community-name SNMP-SECRET\n",
        _vault(tmp_path, "pan.vault"),
        vendor="paloalto",
    )
    for raw in (
        "PAN-HOST",
        "CORP-GROUP",
        "KEYTAB-SECRET",
        "CHALLENGE-SECRET",
        "SNMP-SECRET",
    ):
        assert raw not in paloalto
    assert "HOST_" in paloalto
    assert "OBJ_" in paloalto
    assert paloalto.count("REDACTED_SECRET_") >= 3

    f5 = _sanitize(
        "sys global-settings {\n"
        "    base-dn dc=corp\n"
        "}\n"
        "sys snmp community /Common/COMM1 {\n"
        "    community-name SNMP-SECRET\n"
        "}\n",
        _vault(tmp_path, "f5.vault"),
        vendor="f5",
    )
    for raw in ("dc=corp", "SNMP-SECRET"):
        assert raw not in f5
    assert "OBJ_" in f5
    assert "REDACTED_SECRET_" in f5

    # Sanitized catalog samples must audit clean.
    for sample in (fortigate, huawei, cisco, juniper, paloalto, f5):
        assert _audit_findings(sample, config) == []


# ---------------------------------------------------------------------------
# Part B: independent cyber review findings.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "line",
    [
        "username USER_0001 password REDACTED_SECRET_0001 encrypted LEAKSECRET\n",
        "username USER_0001 password REDACTED_SECRET_0001 version LEAKSECRET\n",
        "username USER_0001 password REDACTED_SECRET_0001 prefer LEAKSECRET\n",
        "username USER_0001 password REDACTED_SECRET_0001 key-id LEAKSECRET\n",
    ],
)
def test_audit_flags_unexpected_trailing_tokens(line: str) -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text(line, "cfg.conf", config)
    secret_findings = [
        finding for finding in findings if finding.category == "unredacted_secret"
    ]
    assert any(
        finding.severity == "CRITICAL" for finding in secret_findings
    )
    assert all("LEAKSECRET" not in finding.snippet for finding in findings)


@pytest.mark.parametrize(
    "line",
    [
        "username USER_0001 password REDACTED_SECRET_0001 autocommand x\n",
        "username USER_0001 password REDACTED_SECRET_0001 access-class ACL_1\n",
        "username USER_0001 password REDACTED_SECRET_0001 privilege 15\n",
        "username USER_0001 password REDACTED_SECRET_0001 version 15.2(4)M6\n",
        "username USER_0001 password REDACTED_SECRET_0001 key-id 5\n",
        "username USER_0001 password REDACTED_SECRET_0001 role network-admin\n",
        "username USER_0001 password REDACTED_SECRET_0001 group netops\n",
        "username USER_0001 password REDACTED_SECRET_0001 rotary 5\n",
        "username USER_0001 password REDACTED_SECRET_0001 timeout 30\n",
        "username USER_0001 password REDACTED_SECRET_0001 level 3\n",
    ],
)
def test_audit_accepts_recognized_safe_trailing_pairs(line: str) -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text(line, "cfg.conf", config)
    assert not any(
        finding.category == "unredacted_secret" for finding in findings
    )


def test_ntp_and_key_string_multi_qualifier_and_trailing_secrets(
    tmp_path: Path,
) -> None:
    config = CloakConfig.from_profile("balanced")
    raw_lines = [
        "ntp authentication-key 1 md5 SecretKey TrailingSecret\n",
        "key-string 7 0 SecretKey\n",
        "key-string 7 SecretKey ExtraSecret\n",
    ]
    for raw in raw_lines:
        findings = audit_text(raw, "cfg.conf", config)
        assert any(
            finding.severity == "CRITICAL"
            and finding.category == "unredacted_secret"
            for finding in findings
        ), raw

    vault = _vault(tmp_path, "ios-ntp.vault")
    output = _sanitize(
        "".join(raw_lines), vault, vendor="cisco_ios"
    )
    for secret in ("SecretKey", "TrailingSecret", "ExtraSecret"):
        assert secret not in output
    assert output.count("REDACTED_SECRET_") >= 5
    assert _audit_findings(output, config, vault) == []

    trailing_placeholder = audit_text(
        "ntp authentication-key 1 md5 REDACTED_SECRET_0001 TrailingSecret\n"
        "key-string 7 0 REDACTED_SECRET_0001 ExtraSecret\n",
        "cfg.conf",
        config,
    )
    assert sum(
        1 for f in trailing_placeholder if f.category == "unredacted_secret"
    ) >= 2


@pytest.mark.parametrize("vendor", ["generic", "fortigate"])
def test_quoted_url_credentials_not_stored_reversibly(
    vendor: str, tmp_path: Path
) -> None:
    vault = _vault(tmp_path, f"{vendor}-url.vault")
    text = 'description "https://user:Pass123!@internal.example.com/path"\n'
    if vendor == "fortigate":
        text = f"set {text}"
    output = _sanitize(text, vault, vendor=vendor)
    assert "Pass123!" not in output
    assert not any(
        "Pass123!" in str(entry.get("real"))
        for entry in vault.entries.values()
    )
    restored = restore_text(output, vault).text
    assert "Pass123!" not in restored
    assert "user:Pass123!" not in restored


def test_quoted_authorization_header_not_stored_reversibly(
    tmp_path: Path,
) -> None:
    vault = _vault(tmp_path, "auth-header.vault")
    token = "dXNlcjpwYXNz"
    output = _sanitize(
        f'description "Authorization: Basic {token}"\n',
        vault,
        vendor="generic",
    )
    assert token not in output
    assert not any(
        token in str(entry.get("real"))
        for entry in vault.entries.values()
    )
    assert token not in restore_text(output, vault).text


def test_unquoted_snmp_community_name_audited(tmp_path: Path) -> None:
    config = CloakConfig.from_profile("balanced")
    cases = [
        (
            "paloalto",
            "set deviceconfig system snmp-setting community LIST-SNMP-RO "
            "community-name SECRETCOMMUNITY\n",
        ),
        ("f5", "community-name SECRETCOMMUNITY\n"),
    ]
    for vendor, line in cases:
        findings = audit_text(line, "cfg.conf", config)
        assert any(
            finding.severity == "CRITICAL"
            and finding.category == "unredacted_secret"
            for finding in findings
        ), vendor

        vault = _vault(tmp_path, f"{vendor}-snmp.vault")
        output = _sanitize(line, vault, vendor=vendor)
        assert "SECRETCOMMUNITY" not in output
        assert "REDACTED_SECRET_" in output
        assert _audit_findings(output, config, vault) == []


def test_f5_irule_path_mapping_and_url_paths(tmp_path: Path) -> None:
    vault = _vault(tmp_path, "f5-irule.vault")
    config = CloakConfig.from_profile("balanced")
    text = (
        "ltm rule /Common/WEB-RULE {\n"
        "    when HTTP_REQUEST {\n"
        "        pool /Common/SECRET-BACKEND-POOL\n"
        "        set u https://host.example.com/path/subpath\n"
        "    }\n"
        "}\n"
    )
    output = _sanitize(text, vault, vendor="f5")
    assert "SECRET-BACKEND-POOL" not in output
    assert re.search(r"pool /PART_\d{4}/OBJ_\d{4}", output)
    assert "https://" in output
    assert "/path/subpath" in output
    assert not re.search(r"https:/(?:PART_|OBJ_)", output)
    assert _audit_findings(output, config, vault) == []


def test_high_entropy_secret_abutting_placeholder_not_bypassed() -> None:
    assert is_high_entropy_secret("REDACTED_SECRET_0001Xy9!AbCdEfGh")
    assert is_high_entropy_secret("OBJ_0001abcdefghijklmnopqrstuv")
    assert not is_high_entropy_secret("REDACTED_SECRET_0001")
    assert not is_high_entropy_secret("REDACTED_SECRET_0001@HOST_0001")
    assert not is_high_entropy_secret("/Common/OBJ_0001")


@pytest.mark.parametrize("key", ["vlan-name", "domain-name"])
@pytest.mark.parametrize(
    ("vendor", "template"),
    [
        ("cisco_ios", "{key} password SecretVal123\n"),
        ("huawei", "{key} password SecretVal123\n"),
        ("juniper", "system {{\n    {key} password SecretVal123;\n}}\n"),
        ("juniper", "{key} password SecretVal123\n"),
        ("f5", "sys global-settings {{\n    {key} password SecretVal123\n}}\n"),
        ("f5", "{key} password SecretVal123\n"),
        ("fortigate", "set {key} password SecretVal123\n"),
    ],
)
def test_schema_identifier_mapping_does_not_consume_secret_keyword(
    key: str,
    vendor: str,
    template: str,
    tmp_path: Path,
) -> None:
    config = CloakConfig.from_profile("balanced")
    vault = _vault(tmp_path, f"{vendor}-{key}.vault")
    output = _sanitize(template.format(key=key), vault, vendor=vendor)
    assert "SecretVal123" not in output
    assert re.search(r"\bpassword\s+REDACTED_SECRET_\d{4}", output)
    for entry in vault.entries.values():
        real = entry.get("real")
        if real is not None:
            assert "SecretVal123" not in str(real)
        if entry.get("reversible"):
            assert "SecretVal123" not in str(real)
    assert _audit_findings(output, config, vault) == []
