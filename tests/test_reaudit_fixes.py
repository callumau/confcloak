"""Regression tests for the second deep security audit findings (#1-#11)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from confcloak.audit import audit_text
from confcloak.cli import app
from confcloak.config import CloakConfig
from confcloak.crypto import (
    FAST_TEST_KDF_PARAMS,
    VaultDecryptionError,
    decrypt_vault_payload,
    derive_key,
    encrypt_vault_payload,
)
from confcloak.parsers import sanitize_files
from confcloak.vault import Vault, VaultError

runner = CliRunner()


def _vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(tmp_path / name, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)


def _env() -> dict[str, str]:
    return {
        "CONFCLOAK_PASSPHRASE": "test-pass",
        "CONFCLOAK_TEST_KDF": "1",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }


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


def _clean_audit_findings(
    text: str, vault: Vault, config: CloakConfig
) -> list:
    ip_state = vault.ip_state
    from confcloak.audit import audit_files

    report = audit_files(
        {"cfg.conf": text},
        config,
        allowed_synthetic_ips=set(ip_state.get("reverse_ips", {}).keys()),
        allowed_synthetic_cidrs=set(ip_state.get("reverse_cidrs", {}).keys()),
    )
    return report.findings


# ---------------------------------------------------------------------------
# #1: XML unrecognized element text and XML secret audit
# ---------------------------------------------------------------------------
def test_1_xml_unrecognized_and_secret_elements_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    xml = (
        "<config>\n"
        "  <pwd>hunter2</pwd>\n"
        "  <Organization>ACME Pty Ltd</Organization>\n"
        "  <SerialNo>FGT60FTK21012345</SerialNo>\n"
        "  <ns:secret>namespaced-secret</ns:secret>\n"
        "</config>\n"
    )
    output = _sanitize(xml, vault, vendor="generic")
    assert "<pwd>REDACTED_SECRET_0001</pwd>" in output
    assert "<Organization>DESC_0001</Organization>" in output
    assert "<SerialNo>DESC_0002</SerialNo>" in output
    assert "<ns:secret>REDACTED_SECRET_0002</ns:secret>" in output
    for leaked in (
        "hunter2",
        "ACME Pty Ltd",
        "FGT60FTK21012345",
        "namespaced-secret",
    ):
        assert leaked not in output
    assert _clean_audit_findings(output, vault, config) == []


def test_1_xml_secret_element_audited() -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text("<Password>hunter2</Password>\n", "x.xml", config)
    secret_findings = [
        finding
        for finding in findings
        if finding.category == "unredacted_secret"
    ]
    assert secret_findings
    assert all(f.severity == "CRITICAL" for f in secret_findings)
    assert all("hunter2" not in f.snippet for f in findings)

    namespaced = audit_text("<ns:pwd>hunter2</ns:pwd>\n", "x.xml", config)
    assert any(
        f.category == "unredacted_secret" and f.severity == "CRITICAL"
        for f in namespaced
    )
    clean = audit_text("<Password>REDACTED_SECRET_0001</Password>\n", "x.xml", config)
    assert not any(f.category == "unredacted_secret" for f in clean)


# ---------------------------------------------------------------------------
# #2: JunOS block comments, Palo Alto tags, generic metadata keys
# ---------------------------------------------------------------------------
def test_2_junos_block_comments_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = (
        "/* ProjectFalcon customer migration */\n"
        "/*\n"
        " * ProjectFalcon multiline note\n"
        " */\n"
        "system {\n"
        "    host-name junos-firewall;\n"
        "}\n"
    )
    output = _sanitize(text, vault, vendor="juniper")
    assert "ProjectFalcon" not in output
    assert "customer migration" not in output
    assert "multiline note" not in output
    assert "/* DESC_" in output
    assert _clean_audit_findings(output, vault, config) == []


def test_2_paloalto_tags_and_generic_organization_redacted(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    palo = (
        "set rulebase security rules allow-web tag CustomerAcme\n"
        "set rulebase security rules allow-db tag [ CustomerBeta CustomerGamma ]\n"
    )
    output = _sanitize(palo, vault, vendor="paloalto")
    for tag in ("CustomerAcme", "CustomerBeta", "CustomerGamma"):
        assert tag not in output
    assert output.count("OBJ_") >= 3
    assert _clean_audit_findings(output, vault, config) == []

    generic = _sanitize("organization ACME\ncompany AcmeCorp\nserial-number FGT123\n", vault)
    for raw in ("ACME", "AcmeCorp", "FGT123"):
        assert raw not in generic
    assert generic.count("DESC_") >= 3


# ---------------------------------------------------------------------------
# #3: URL-embedded credentials and HTTP Authorization headers
# ---------------------------------------------------------------------------
def test_3_url_credentials_sanitized_and_audited(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = "url https://admin:S3cr3t@proxy/api\n"
    output = _sanitize(text, vault, vendor="generic")
    assert "admin" not in output
    assert "S3cr3t" not in output
    assert "proxy" not in output
    assert "https://REDACTED_SECRET_0001@HOST_" in output
    assert _clean_audit_findings(output, vault, config) == []

    raw_findings = audit_text(text, "cfg.conf", config)
    url_findings = [
        f
        for f in raw_findings
        if f.category == "unredacted_secret" and f.severity == "CRITICAL"
    ]
    assert url_findings
    assert all("S3cr3t" not in f.snippet for f in raw_findings)
    assert all("admin" not in f.snippet for f in raw_findings)


@pytest.mark.parametrize("scheme", ["Basic", "Bearer"])
def test_3_authorization_header_sanitized_and_audited(
    scheme: str, tmp_path: Path
) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    token = "dXNlcjpwYXNz" if scheme == "Basic" else "eyJhbGciOiJIUzI1NiJ9.payload"
    text = f"Authorization: {scheme} {token}\n"
    output = _sanitize(text, vault, vendor="generic")
    assert token not in output
    assert f"Authorization: {scheme} REDACTED_SECRET_0001" in output
    assert _clean_audit_findings(output, vault, config) == []

    raw_findings = audit_text(text, "cfg.conf", config)
    auth_findings = [
        f
        for f in raw_findings
        if f.category == "unredacted_secret" and f.severity == "CRITICAL"
    ]
    assert auth_findings
    assert all(token not in f.snippet for f in raw_findings)

    clean_findings = audit_text(
        f"Authorization: {scheme} REDACTED_SECRET_0001\n", "cfg.conf", config
    )
    assert not any(
        f.category == "unredacted_secret" for f in clean_findings
    )


# ---------------------------------------------------------------------------
# #4: Unified comprehensive max-sec interface regex
# ---------------------------------------------------------------------------
def test_4_maxsec_interface_regex_sanitizes_and_audits(tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    max_sec = CloakConfig.from_profile("max-sec")
    tokens = (
        "Serial0/0/0",
        "Vlan-interface520",
        "Vlanif20",
        "wan1",
        "BVI1",
    )
    text = (
        "ip route 0.0.0.0 0.0.0.0 Serial0/0/0\n"
        "interface Vlan-interface520\n"
        "interface Vlanif20\n"
        "interface wan1\n"
        "interface BVI1\n"
    )
    output = _sanitize(text, vault, vendor="cisco_ios", profile="max-sec")
    for token in tokens:
        assert token not in output, token
    assert output.count("IFACE_") >= 5
    assert _clean_audit_findings(output, vault, max_sec) == []

    raw_findings = audit_text(text, "raw.conf", max_sec)
    interface_findings = [
        f for f in raw_findings if f.category == "unredacted_interface"
    ]
    assert len(interface_findings) >= 5
    for finding in interface_findings:
        assert finding.severity == "HIGH"
        for token in tokens:
            assert token not in finding.snippet


# ---------------------------------------------------------------------------
# #5: Generic FQDN domain detector
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "host",
    [
        "time.acme.group",
        "stream.acme.tv",
        "portal.acme.int",
        "chat.acme.me",
    ],
)
def test_5_generic_tld_fqdn_detected_and_redacted(host: str, tmp_path: Path) -> None:
    vault = _vault(tmp_path)
    config = CloakConfig.from_profile("balanced")
    text = f"ntp server {host}\n"
    findings = audit_text(text, "cfg.conf", config)
    assert any(f.category == "fqdn" and f.severity == "HIGH" for f in findings)
    assert all(host not in f.snippet for f in findings)
    output = _sanitize(text, vault, vendor="generic")
    assert host not in output
    assert "FQDN_" in output
    assert _clean_audit_findings(output, vault, config) == []


def test_5_fqdn_non_domains_not_false_positives() -> None:
    config = CloakConfig.from_profile("balanced")
    text = (
        "config remote.address=1.2.3.4\n"
        "local.role=ebgp\n"
        "system.global\n"
        "file config.json\n"
        "ip.address 10.0.0.1\n"
        "mask 255.255.255.0\n"
    )
    findings = audit_text(text, "cfg.conf", config)
    assert not any(f.category == "fqdn" for f in findings)


# ---------------------------------------------------------------------------
# #6: Zero raw leaks in audit snippets
# ---------------------------------------------------------------------------
def test_6_secret_remainder_and_unbalanced_quote_snippets_redacted() -> None:
    config = CloakConfig.from_profile("balanced")
    findings = audit_text("password hunter2 supersecret\n", "x.conf", config)
    secret = [f for f in findings if f.category == "unredacted_secret"]
    assert secret
    assert secret[0].snippet == "password [LEAK_REDACTED]"
    assert "hunter2" not in secret[0].snippet
    assert "supersecret" not in secret[0].snippet

    quote = audit_text(
        'set description "Acme Customer Portal\n', "x.conf", config
    )
    unbalanced = [f for f in quote if f.category == "unbalanced_quote"]
    assert unbalanced
    assert unbalanced[0].snippet == "[LEAK_REDACTED]"


def test_6_audit_json_report_contains_zero_raw_leaks(tmp_path: Path) -> None:
    source = tmp_path / "raw.conf"
    source.write_text(
        "password hunter2 supersecret\n"
        "url https://admin:S3cr3t@proxy/api\n"
        "Authorization: Basic dXNlcjpwYXNz\n"
        'set description "Acme Customer Portal\n',
        encoding="utf-8",
    )
    report_path = tmp_path / "report.json"
    result = runner.invoke(
        app,
        ["audit", str(source), "--report", str(report_path)],
        env=_env(),
    )
    assert result.exit_code == 1, result.output
    report_text = report_path.read_text(encoding="utf-8")
    for raw in (
        "hunter2",
        "supersecret",
        "S3cr3t",
        "admin:",
        "dXNlcjpwYXNz",
        "Acme Customer Portal",
    ):
        assert raw not in report_text
    assert "[LEAK_REDACTED]" in report_text
    data = json.loads(report_text)
    assert data["passed"] is False


# ---------------------------------------------------------------------------
# #7: KDF parameter bounds validation everywhere
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_params",
    [
        {**FAST_TEST_KDF_PARAMS, "memory_cost": 1024},
        {**FAST_TEST_KDF_PARAMS, "time_cost": 99},
        {**FAST_TEST_KDF_PARAMS, "parallelism": 0},
        {**FAST_TEST_KDF_PARAMS, "hash_len": 16},
        {**FAST_TEST_KDF_PARAMS, "extra": 1},
    ],
)
def test_7_out_of_bounds_kdf_params_rejected(
    bad_params: dict[str, int], tmp_path: Path
) -> None:
    with pytest.raises(VaultError):
        Vault.create(tmp_path / "bad.vault", "test-pass", kdf_params=bad_params)
    with pytest.raises(VaultDecryptionError):
        encrypt_vault_payload(b"payload", "test-pass", bad_params)
    with pytest.raises(VaultDecryptionError):
        derive_key("test-pass", b"0" * 32, bad_params)


def test_7_vault_open_rejects_payload_kdf_params_out_of_bounds(
    tmp_path: Path,
) -> None:
    path = tmp_path / "vault"
    Vault.create(path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    payload = json.loads(
        decrypt_vault_payload(path.read_bytes(), "test-pass").decode("utf-8")
    )
    payload["kdf_params"]["memory_cost"] = 999999999
    blob = encrypt_vault_payload(
        json.dumps(payload).encode("utf-8"), "test-pass", FAST_TEST_KDF_PARAMS
    )
    path.write_bytes(blob)
    with pytest.raises(VaultError):
        Vault.open(path, "test-pass")


# ---------------------------------------------------------------------------
# #8: Vault parent-directory symlink rejection
# ---------------------------------------------------------------------------
def test_8_vault_create_and_save_reject_symlinked_paths(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir, target_is_directory=True)

    with pytest.raises(VaultError):
        Vault.create(link_dir / "vault", "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    assert not (real_dir / "vault").exists()

    victim = tmp_path / "victim.txt"
    victim.write_text("VICTIM", encoding="utf-8")
    target_link = tmp_path / "vault-link"
    target_link.symlink_to(victim)
    with pytest.raises(VaultError):
        Vault.create(target_link, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    assert victim.read_text(encoding="utf-8") == "VICTIM"

    vault = Vault.create(
        tmp_path / "safe.vault", "test-pass", kdf_params=FAST_TEST_KDF_PARAMS
    )
    vault.path = link_dir / "vault"
    with pytest.raises(VaultError):
        vault.save()
    assert not (real_dir / "vault").exists()

    vault.path = target_link
    with pytest.raises(VaultError):
        vault.save()
    assert victim.read_text(encoding="utf-8") == "VICTIM"


# ---------------------------------------------------------------------------
# #9: CLI path-aliasing guards include AI_CONTEXT.md and report paths
# ---------------------------------------------------------------------------
def test_9_cli_rejects_report_output_and_ai_context_aliases(
    tmp_path: Path,
) -> None:
    env = _env()
    vault_path = tmp_path / "vault.bin"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    source = tmp_path / "source.conf"
    source.write_text("hostname branch-router-01\n", encoding="utf-8")
    out_path = tmp_path / "out.conf"

    # --report equal to -o.
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(out_path),
            "--report",
            str(out_path),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert not out_path.exists()

    # --report equal to the computed AI_CONTEXT.md path.
    ai_context_path = tmp_path / "AI_CONTEXT.md"
    result = runner.invoke(
        app,
        [
            "clean",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(out_path),
            "--report",
            str(ai_context_path),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert not ai_context_path.exists()

    # Input file itself named AI_CONTEXT.md aliases the generated context file.
    alias_source = tmp_path / "AI_CONTEXT.md"
    alias_source.write_text("hostname branch-router-02\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["clean", str(alias_source), "--vault", str(vault_path)],
        env=env,
    )
    assert result.exit_code != 0, result.output


# ---------------------------------------------------------------------------
# #10 / #11 / CI polish: pinned build backend and checkout credential isolation
# ---------------------------------------------------------------------------
def test_10_ci_and_build_backend_polish() -> None:
    root = Path(__file__).resolve().parent.parent
    pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
    assert 'requires = ["hatchling==' in pyproject
    ci = (root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "persist-credentials: false" in ci
