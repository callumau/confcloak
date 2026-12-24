"""Tests for configurable synthetic pools and Markdown restore reports."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

from confcloak.ai_context import render_ai_context_markdown
from confcloak.cli import app
from confcloak.config import CloakConfig
from confcloak.crypto import FAST_TEST_KDF_PARAMS
from confcloak.ip_mapper import IPMapper
from confcloak.restore import render_restore_report_markdown, restore_text
from confcloak.vault import Vault

runner = CliRunner()
FIXTURE_DIR = Path(__file__).parent / "fixtures" / "vendors"


def _new_vault(tmp_path: Path, name: str = "test.vault") -> Vault:
    return Vault.create(
        tmp_path / name,
        "test-pass",
        kdf_params=FAST_TEST_KDF_PARAMS,
    )


def _env() -> dict[str, str]:
    return {
        "CONFCLOAK_PASSPHRASE": "test-pass",
        "CONFCLOAK_TEST_KDF": "1",
        "COLUMNS": "200",
        "NO_COLOR": "1",
    }


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _unmapped_pool_ip(syn_net: ipaddress.IPv4Network) -> str:
    pool = ipaddress.IPv4Network("100.64.0.0/10")
    candidate = pool.network_address + 1
    while candidate in syn_net:
        candidate += 1
    return str(candidate)


def test_cloak_config_custom_pools_and_validation(tmp_path: Path) -> None:
    config = CloakConfig(
        synthetic_private_pools=["100.64.0.0/10", "240.0.0.0/4"],
        synthetic_public_pools=["198.18.0.0/15"],
        synthetic_ipv6_private_pools=["fd00::/8"],
        synthetic_ipv6_public_pools=["2001:db8::/32"],
    )
    assert config.synthetic_private_pools == ["100.64.0.0/10", "240.0.0.0/4"]

    defaults = CloakConfig()
    assert defaults.synthetic_private_pools == ["100.64.0.0/10", "240.0.0.0/5"]
    assert defaults.synthetic_public_pools == [
        "198.18.0.0/15",
        "248.0.0.0/6",
        "252.0.0.0/7",
    ]
    assert defaults.synthetic_ipv6_private_pools == ["fd00::/8"]
    assert defaults.synthetic_ipv6_public_pools == [
        "2001:db8::/32",
        "3fff::/20",
    ]

    with pytest.raises(ValueError):
        CloakConfig(synthetic_private_pools=[])
    with pytest.raises(ValueError):
        CloakConfig(synthetic_private_pools=["not-a-cidr"])
    with pytest.raises(ValueError):
        CloakConfig(synthetic_private_pools=["fd00::/8"])
    with pytest.raises(ValueError):
        CloakConfig(synthetic_ipv6_private_pools=["10.0.0.0/8"])
    with pytest.raises(ValueError):
        CloakConfig(synthetic_public_pools=["198.18.0.1/15"])

    bad_cfg = tmp_path / "bad-pools.json"
    bad_cfg.write_text(
        json.dumps({"synthetic_private_pools": ["999.0.0.0/8"]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        CloakConfig.from_json_file(bad_cfg)


def test_custom_pools_mapping_spillover_and_vault_persistence(tmp_path: Path) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(
        vault,
        mode="topology",
        private_pools=["240.0.0.0/24", "241.0.0.0/24"],
    )
    mapper.collect_from_text(
        "network 10.10.1.0/24\nnetwork 10.10.2.0/24\nhost 10.10.1.5\n"
    )
    mapper.finalize_allocations()

    first = ipaddress.IPv4Network(mapper.map_ipv4_cidr("10.10.1.0/24"))
    second = ipaddress.IPv4Network(mapper.map_ipv4_cidr("10.10.2.0/24"))
    assert first == ipaddress.IPv4Network("240.0.0.0/24")
    assert second == ipaddress.IPv4Network("241.0.0.0/24")
    host = ipaddress.IPv4Address(mapper.map_ipv4("10.10.1.5"))
    assert host in first
    assert int(host) - int(first.network_address) == 5

    assert vault.ip_state["pools"]["private_pools"] == [
        "240.0.0.0/24",
        "241.0.0.0/24",
    ]
    assert vault.ip_state["pools"]["public_pools"] == [
        "198.18.0.0/15",
        "248.0.0.0/6",
        "252.0.0.0/7",
    ]
    vault.save()

    reopened = Vault.open(vault.path, "test-pass")
    assert reopened.ip_state["pools"]["private_pools"] == [
        "240.0.0.0/24",
        "241.0.0.0/24",
    ]
    reloaded = IPMapper(reopened, mode="topology")
    assert reloaded.private_pools == [
        ipaddress.IPv4Network("240.0.0.0/24"),
        ipaddress.IPv4Network("241.0.0.0/24"),
    ]


def test_custom_pools_avoid_real_collected_networks(tmp_path: Path) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(
        vault,
        mode="topology",
        private_pools=["240.0.0.0/22"],
    )
    mapper.collect_from_text("real 240.0.0.0/24\nother 10.50.10.0/24\n")
    mapper.finalize_allocations()
    synthetic = ipaddress.IPv4Network(mapper.map_ipv4_cidr("10.50.10.0/24"))
    assert synthetic.subnet_of(ipaddress.IPv4Network("240.0.0.0/22"))
    assert not synthetic.overlaps(ipaddress.IPv4Network("240.0.0.0/24"))
    mapped_real = ipaddress.IPv4Network(mapper.map_ipv4_cidr("240.0.0.0/24"))
    assert not mapped_real.overlaps(ipaddress.IPv4Network("240.0.0.0/24"))


def test_subnet_level_reverse_translation_tracking_and_ipv6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text(
        "network 10.50.10.0/24\nhost 10.50.10.1\nhost 10.50.10.5\n"
        "v6net 2606:4700:10::/48\n"
    )
    mapper.finalize_allocations()

    syn_cidr = mapper.map_ipv4_cidr("10.50.10.0/24")
    syn_net = ipaddress.IPv4Network(syn_cidr)
    syn_1 = mapper.map_ipv4("10.50.10.1")
    syn_5 = mapper.map_ipv4("10.50.10.5")
    ai_new = str(syn_net.network_address + 50)
    unmapped = _unmapped_pool_ip(syn_net)

    syn_v6_cidr = mapper.map_ipv6_cidr("2606:4700:10::/48")
    syn_v6_net = ipaddress.IPv6Network(syn_v6_cidr)
    ai_v6 = str(syn_v6_net.network_address + 0x50)

    secret = vault.get_or_create(
        "SECRET", "lab-password", reversible=False, prefix="SECRET"
    )

    sanitized = "\n".join(
        [
            f"host-1 {syn_1}",
            f"host-5 {syn_5}",
            f"ai-host {ai_new}",
            f"ai-route {ai_new}/32",
            f"password {secret}",
            "object HOST_9999",
            f"unmapped {unmapped}",
            f"ai-v6 {ai_v6}",
            f"ai-v6-route {ai_v6}/128",
            f"network {syn_cidr}",
        ]
    ) + "\n"

    result = restore_text(sanitized, vault)
    lines = result.text.splitlines()
    assert lines[0] == "host-1 10.50.10.1"
    assert lines[1] == "host-5 10.50.10.5"
    assert lines[2] == f"ai-host {ai_new}"
    assert lines[3] == f"ai-route {ai_new}/32"
    assert f"password {secret}" in lines[4]
    assert lines[6] == f"unmapped {unmapped}"
    assert lines[7] == f"ai-v6 {ai_v6}"
    assert lines[8] == f"ai-v6-route {ai_v6}/128"
    assert lines[9] == "network 10.50.10.0/24"

    assert result.redacted_secrets_untouched == [secret]
    assert result.redacted_secret_locations == [
        {
            "line": 5,
            "token": secret,
            "context": f"password {secret}",
        }
    ]
    assert result.unknown_placeholders == ["HOST_9999"]
    assert result.unknown_placeholder_locations == [
        {"line": 6, "token": "HOST_9999"}
    ]

    mapped_reason = (
        f"Inside mapped synthetic subnet {syn_cidr} (real 10.50.10.0/24) "
        "\u2014 not auto-translated to avoid IPAM collision"
    )
    assert result.new_ips_to_assign == [
        {"line": 3, "ip": ai_new, "reason": mapped_reason},
        {"line": 4, "ip": f"{ai_new}/32", "reason": mapped_reason},
        {
            "line": 7,
            "ip": unmapped,
            "reason": (
                "Inside synthetic pool \u2014 not in original configs; "
                "assign free IP from IPAM"
            ),
        },
        {
            "line": 8,
            "ip": ai_v6,
            "reason": (
                f"Inside mapped synthetic subnet {syn_v6_cidr} "
                "(real 2606:4700:10::/48) \u2014 not auto-translated to avoid IPAM collision"
            ),
        },
        {
            "line": 9,
            "ip": f"{ai_v6}/128",
            "reason": (
                f"Inside mapped synthetic subnet {syn_v6_cidr} "
                "(real 2606:4700:10::/48) \u2014 not auto-translated to avoid IPAM collision"
            ),
        },
    ]


def test_new_ai_proposed_ips_left_untranslated_and_structural_skipped(
    tmp_path: Path,
) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("network 10.50.10.0/24\n")
    mapper.finalize_allocations()
    mapper.map_ipv4_cidr("10.50.10.0/24")

    sanitized = "\n".join(
        [
            "new-range 192.0.2.0/24",
            "new-host 192.0.2.10",
            "default 0.0.0.0/0",
            "mask 255.255.255.0",
            "wildcard 0.0.0.255",
            "ospf 224.0.0.5",
            "loopback 127.0.0.1",
            "broadcast 255.255.255.255",
            "v6-any ::",
            "v6-loopback ::1",
            "v6-linklocal ff02::1",
            "version 1.2.3.4",
            "oid 1.3.6.1",
            "oid-full 1.3.6.1.4.1.9.1.2",
        ]
    ) + "\n"

    result = restore_text(sanitized, vault)
    assert result.text == sanitized
    reason = (
        "New AI-proposed IP/range outside synthetic pools \u2014 "
        "assign free IP/range from IPAM"
    )
    assert result.new_ips_to_assign == [
        {"line": 1, "ip": "192.0.2.0/24", "reason": reason},
        {"line": 2, "ip": "192.0.2.10", "reason": reason},
    ]


def test_restore_preserves_line_endings(tmp_path: Path) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("host 10.1.2.3\n")
    mapper.finalize_allocations()
    syn = mapper.map_ipv4("10.1.2.3")
    secret = vault.get_or_create("SECRET", "pw", reversible=False, prefix="SECRET")
    text = f"host {syn}\r\npassword {secret}\r\n"
    result = restore_text(text, vault)
    assert result.text == "host 10.1.2.3\r\npassword REDACTED_SECRET_0001\r\n"


def test_render_restore_report_markdown(tmp_path: Path) -> None:
    vault = _new_vault(tmp_path)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("network 10.50.10.0/24\n")
    mapper.finalize_allocations()
    syn_cidr = mapper.map_ipv4_cidr("10.50.10.0/24")
    syn_net = ipaddress.IPv4Network(syn_cidr)
    ai_new = str(syn_net.network_address + 50)
    unmapped = _unmapped_pool_ip(syn_net)
    secret = vault.get_or_create(
        "SECRET", "prod-psk", reversible=False, prefix="SECRET"
    )
    sanitized = "\n".join(
        [
            f"password {secret}",
            f"new-route {ai_new}/32",
            "object HOST_9999",
            f"stray {unmapped}",
            "rfc5737 192.0.2.0/24",
        ]
    ) + "\n"
    result = restore_text(sanitized, vault)
    assert f"new-route {ai_new}/32" in result.text
    report = render_restore_report_markdown({"fw.sanitized.conf": result})
    assert "# ConfCloak Restore Report" in report
    assert "| Files restored | 1 |" in report
    assert "| New / untranslated IPs requiring IPAM assignment | 3 |" in report
    assert "## Secrets Requiring Re-Insertion" in report
    assert "- [ ] `fw.sanitized.conf` line 1" in report
    assert secret in report
    assert "password REDACTED_SECRET_0001" in report
    assert "## New / Untranslated IPs Requiring Real IPAM Assignment" in report
    assert "- [ ] `fw.sanitized.conf` line 2" in report
    assert "- [ ] `fw.sanitized.conf` line 4" in report
    assert "- [ ] `fw.sanitized.conf` line 5" in report
    assert f"`{ai_new}/32`" in report
    assert syn_cidr in report
    assert "10.50.10.0/24" in report
    assert "not auto-translated to avoid IPAM collision" in report
    assert "10.50.10.50/32" not in report
    assert unmapped in report
    assert "Inside synthetic pool" in report
    assert "192.0.2.0/24" in report
    assert "New AI-proposed IP/range outside synthetic pools" in report
    assert "| File | Line | IP / CIDR | Note |" in report
    assert "## Warnings" in report
    assert "HOST_9999" in report
    assert "### Hallucinated / Unknown Placeholders" in report


def test_cli_restore_report_autowrite_options_and_symlink_rejection(
    tmp_path: Path,
) -> None:
    env = _env()
    vault_path = tmp_path / ".confcloak.vault"
    vault = Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    mapper = IPMapper(vault, mode="topology")
    mapper.collect_from_text("network 10.50.10.0/24\n")
    mapper.finalize_allocations()
    syn_cidr = mapper.map_ipv4_cidr("10.50.10.0/24")
    syn_net = ipaddress.IPv4Network(syn_cidr)
    ai_new = str(syn_net.network_address + 50)
    secret = vault.get_or_create(
        "SECRET", "lab-password", reversible=False, prefix="SECRET"
    )
    vault.save()

    source = tmp_path / "fw.sanitized.conf"
    source.write_text(
        f"password {secret}\nnew-host {ai_new}\nobject HOST_9999\n",
        encoding="utf-8",
    )

    out = tmp_path / "fw.restored.conf"
    result = runner.invoke(
        app,
        ["restore", str(source), "--vault", str(vault_path), "-o", str(out)],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert "New/untranslated IPs requiring IPAM assignment" in result.output
    report = Path(f"{out}.restore-report.md")
    assert report.is_file()
    if os.name == "posix":
        assert _mode(report) == 0o600
    restored_text = out.read_text(encoding="utf-8")
    assert f"new-host {ai_new}" in restored_text
    assert "10.50.10.50" not in restored_text
    report_text = report.read_text(encoding="utf-8")
    assert secret in report_text
    assert ai_new in report_text
    assert "10.50.10.50" not in report_text
    assert "HOST_9999" in report_text
    assert "## New / Untranslated IPs Requiring Real IPAM Assignment" in report_text

    custom_report = tmp_path / "custom-report.md"
    custom_out = tmp_path / "custom.restored.conf"
    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(custom_out),
            "--report",
            str(custom_report),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert custom_report.is_file()
    assert not Path(f"{custom_out}.restore-report.md").exists()

    no_report_out = tmp_path / "noreport.restored.conf"
    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(no_report_out),
            "--no-report",
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert not Path(f"{no_report_out}.restore-report.md").exists()

    input_dir = tmp_path / "input-dir"
    input_dir.mkdir()
    (input_dir / "r1.conf").write_text(f"host {ai_new}\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["restore", str(input_dir), "--vault", str(vault_path)],
        env=env,
    )
    assert result.exit_code == 0, result.output
    dir_report = input_dir / "restored" / "RESTORE_REPORT.md"
    assert dir_report.is_file()
    if os.name == "posix":
        assert _mode(dir_report) == 0o600

    victim = tmp_path / "victim.txt"
    victim.write_text("VICTIM-CONTENT", encoding="utf-8")
    report_link = tmp_path / "report-link.md"
    report_link.symlink_to(victim)
    result = runner.invoke(
        app,
        [
            "restore",
            str(source),
            "--vault",
            str(vault_path),
            "-o",
            str(tmp_path / "blocked.restored.conf"),
            "--report",
            str(report_link),
        ],
        env=env,
    )
    assert result.exit_code != 0, result.output
    assert victim.read_text(encoding="utf-8") == "VICTIM-CONTENT"


def test_cli_clean_generates_ai_context_markdown(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / ".confcloak.vault"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    config_path = tmp_path / ".confcloak.json"
    CloakConfig.from_profile("balanced").to_json_file(config_path)

    input_dir = tmp_path / "configs"
    input_dir.mkdir()
    shutil.copyfile(FIXTURE_DIR / "01_fortigate.conf", input_dir / "fw.conf")
    out_dir = tmp_path / "sanitized"

    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "-o",
            str(out_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    ai_context = out_dir / "AI_CONTEXT.md"
    assert ai_context.is_file()
    if os.name == "posix":
        assert _mode(ai_context) == 0o600
    text = ai_context.read_text(encoding="utf-8")
    assert "profile: balanced" in text
    assert "`100.64.0.0/10`" in text
    assert "`198.18.0.0/15`" in text
    assert "REDACTED_SECRET_" in text
    assert "Preserve existing tokens verbatim" in text
    assert "| `FILE_0001.conf` | `fortigate` |" in text
    assert "fw.conf" not in text
    assert str(ai_context) in result.output

    no_context_out = tmp_path / "sanitized-no-context"
    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "-o",
            str(no_context_out),
            "--no-ai-context",
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert not (no_context_out / "AI_CONTEXT.md").exists()


def test_cli_restore_skips_ai_context_markdown(tmp_path: Path) -> None:
    env = _env()
    vault_path = tmp_path / ".confcloak.vault"
    Vault.create(vault_path, "test-pass", kdf_params=FAST_TEST_KDF_PARAMS)
    config_path = tmp_path / ".confcloak.json"
    CloakConfig.from_profile("balanced").to_json_file(config_path)

    input_dir = tmp_path / "configs"
    input_dir.mkdir()
    shutil.copyfile(FIXTURE_DIR / "01_fortigate.conf", input_dir / "fw.conf")
    sanitized_dir = tmp_path / "sanitized"
    result = runner.invoke(
        app,
        [
            "clean",
            str(input_dir),
            "--vault",
            str(vault_path),
            "--config",
            str(config_path),
            "-o",
            str(sanitized_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert (sanitized_dir / "AI_CONTEXT.md").is_file()

    restored_dir = tmp_path / "restored"
    result = runner.invoke(
        app,
        [
            "restore",
            str(sanitized_dir),
            "--vault",
            str(vault_path),
            "-o",
            str(restored_dir),
        ],
        env=env,
    )
    assert result.exit_code == 0, result.output
    assert not (restored_dir / "AI_CONTEXT.md").exists()
    assert (restored_dir / "fw.conf").is_file()
    assert "fw-edge-01" in (restored_dir / "fw.conf").read_text(encoding="utf-8")


def test_render_ai_context_markdown_both_ip_modes() -> None:
    vendors = {"fw.conf": "fortigate"}
    topology = render_ai_context_markdown(
        CloakConfig(ip_mode="topology"), vendors
    )
    assert "Topology-Preserving Mode" in topology
    assert "`100.64.0.0/10`" in topology
    assert "| `fw.conf` | `fortigate` |" in topology

    opaque = render_ai_context_markdown(
        CloakConfig(ip_mode="opaque"), vendors
    )
    assert "Opaque Token Mode" in opaque
    assert "`IP_####`" in opaque
    assert "`NET_####`" in opaque
    assert "| `fw.conf` | `fortigate` |" in opaque
