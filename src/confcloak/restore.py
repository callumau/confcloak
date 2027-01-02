"""Safe re-hydration engine for confcloak placeholders and synthetic IPs."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from confcloak.audit import PLACEHOLDER_RE
from confcloak.ip_mapper import (
    is_special_ipv4,
    is_special_ipv6,
    is_subnet_mask,
    is_wildcard_mask,
)
from confcloak.vault import Vault

_REDACTED_RE = re.compile(r"\bREDACTED_[A-Za-z0-9_]+_\d{4}\b")

_V6_ADDR_PATTERN = (
    r"(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:)"
)
_GENERIC_V6_CIDR = (
    rf"(?<![0-9A-Fa-f:])(?:{_V6_ADDR_PATTERN})/\d{{1,3}}(?![0-9A-Fa-f:/])"
)
_GENERIC_V4_CIDR = (
    r"(?<![A-Za-z0-9.])\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}(?!\d)"
)
_GENERIC_V4_SLASH_MASK = (
    r"(?<![A-Za-z0-9.])\d{1,3}(?:\.\d{1,3}){3}/"
    r"\d{1,3}(?:\.\d{1,3}){3}(?![A-Za-z0-9.])"
)
_GENERIC_V6_BARE = (
    rf"(?<![0-9A-Fa-f:])(?:{_V6_ADDR_PATTERN})(?![0-9A-Fa-f:]|/)"
)
_GENERIC_V4_BARE = (
    r"(?<![A-Za-z0-9.])\d{1,3}(?:\.\d{1,3}){3}"
    r"(?![A-Za-z0-9]|\.\d|/\d)"
)
_GENERIC_PLACEHOLDER = (
    r"(?:(?<![A-Za-z0-9_])|(?<=\^C))"
    + PLACEHOLDER_RE.pattern
    + r"(?![A-Za-z0-9_])"
)
_FAST_RESTORE_RE = re.compile(
    "|".join(
        f"(?:{part})"
        for part in (
            _GENERIC_V6_CIDR,
            _GENERIC_V4_SLASH_MASK,
            _GENERIC_V4_CIDR,
            _GENERIC_V6_BARE,
            _GENERIC_V4_BARE,
            _GENERIC_PLACEHOLDER,
        )
    )
)
_DOT_DIGIT_RE = re.compile(r"\.\d")
_VERSION_PREFIX_RE = re.compile(
    r"(?i)\b(?:version|ver|firmware|fw|software|release|build|oid|sysdescr)\b"
    r"[^\n]{0,24}$"
)

_REASON_MAPPED_SUBNET = (
    "Inside mapped synthetic subnet {syn_net} (real {real_net}) — "
    "not auto-translated to avoid IPAM collision"
)
_REASON_SYNTHETIC_POOL = (
    "Inside synthetic pool — not in original configs; assign free IP from IPAM"
)
_REASON_OUTSIDE_POOLS = (
    "New AI-proposed IP/range outside synthetic pools — assign free IP/range from IPAM"
)


@dataclass
class RestoreResult:
    text: str
    replacements_made: int = 0
    redacted_secrets_untouched: list[str] = field(default_factory=list)
    unknown_placeholders: list[str] = field(default_factory=list)
    new_ips_to_assign: list[dict[str, Any]] = field(default_factory=list)
    redacted_secret_locations: list[dict[str, Any]] = field(default_factory=list)
    unknown_placeholder_locations: list[dict[str, Any]] = field(default_factory=list)


def _build_replacement_pattern(
    cidr_map: dict[str, str],
    ip_map: dict[str, str],
    token_map: dict[str, str],
) -> tuple[re.Pattern[str] | None, dict[str, str]]:
    combined: dict[str, str] = {}
    extra_parts: list[str] = []

    def register(kind: str, key: str, value: str) -> None:
        if key in combined:
            return
        combined[key] = value
        if _FAST_RESTORE_RE.fullmatch(key):
            return
        escaped = re.escape(key)
        if kind == "cidr":
            extra_parts.append(r"(?<![0-9A-Fa-f:.])" + escaped + r"(?![0-9A-Fa-f:/])")
        elif kind == "ip":
            if ":" in key:
                extra_parts.append(r"(?<![0-9A-Fa-f:])" + escaped + r"(?![0-9A-Fa-f:])")
            else:
                extra_parts.append(r"(?<![0-9.])" + escaped + r"(?![0-9.])")
        else:
            extra_parts.append(
                r"(?:(?<![A-Za-z0-9_])|(?<=\^C))"
                + escaped
                + r"(?![A-Za-z0-9_])"
            )

    for key in sorted(cidr_map, key=len, reverse=True):
        register("cidr", key, cidr_map[key])
    for key in sorted(ip_map, key=len, reverse=True):
        register("ip", key, ip_map[key])
    for key in sorted(token_map, key=len, reverse=True):
        register("token", key, token_map[key])

    if not extra_parts:
        return _FAST_RESTORE_RE, combined

    parts = [
        _GENERIC_V6_CIDR,
        _GENERIC_V4_SLASH_MASK,
        _GENERIC_V4_CIDR,
        _GENERIC_V6_BARE,
        _GENERIC_V4_BARE,
        _GENERIC_PLACEHOLDER,
        *extra_parts,
    ]
    return re.compile("|".join(f"(?:{part})" for part in parts)), combined


def _load_subnet_mappings(
    vault: Vault,
) -> tuple[
    list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Network]],
    list[tuple[ipaddress.IPv6Network, ipaddress.IPv6Network]],
]:
    v4: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Network]] = []
    v6: list[tuple[ipaddress.IPv6Network, ipaddress.IPv6Network]] = []
    for entry in vault.ip_state.get("ipv4_networks", []):
        try:
            real = ipaddress.IPv4Network(entry["real"])
            syn = ipaddress.IPv4Network(entry["syn"])
        except (KeyError, TypeError, ValueError):
            continue
        if real.prefixlen == syn.prefixlen:
            v4.append((syn, real))
    for entry in vault.ip_state.get("ipv6_networks", []):
        try:
            real = ipaddress.IPv6Network(entry["real"])
            syn = ipaddress.IPv6Network(entry["syn"])
        except (KeyError, TypeError, ValueError):
            continue
        if real.prefixlen == syn.prefixlen:
            v6.append((syn, real))
    v4.sort(key=lambda pair: pair[0].prefixlen, reverse=True)
    v6.sort(key=lambda pair: pair[0].prefixlen, reverse=True)
    return v4, v6


def _load_synthetic_pools(
    vault: Vault,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    raw = vault.ip_state.get("pools")
    cidrs: list[Any] = []
    if isinstance(raw, dict):
        for value in raw.values():
            if isinstance(value, str):
                cidrs.append(value)
            elif isinstance(value, (list, tuple, set)):
                cidrs.extend(value)
    elif isinstance(raw, (list, tuple, set)):
        cidrs.extend(raw)
    for cidr in cidrs:
        if not isinstance(cidr, str):
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            if net not in v4:
                v4.append(net)
        elif isinstance(net, ipaddress.IPv6Network):
            if net not in v6:
                v6.append(net)
    return v4, v6


def _find_subnet_mapping(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    v4_maps: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Network]],
    v6_maps: list[tuple[ipaddress.IPv6Network, ipaddress.IPv6Network]],
) -> tuple[ipaddress.IPv4Network, ipaddress.IPv4Network] | tuple[
    ipaddress.IPv6Network, ipaddress.IPv6Network
] | None:
    if isinstance(ip, ipaddress.IPv4Address):
        for syn, real in v4_maps:
            if ip in syn:
                return syn, real
        return None
    for syn, real in v6_maps:
        if ip in syn:
            return syn, real
    return None


def _is_version_or_oid(line: str, start: int, end: int) -> bool:
    """Return True if an IPv4-looking token is a version string or OID fragment."""
    if start > 0 and line[start - 1] == ".":
        return True
    if _DOT_DIGIT_RE.match(line[end:]):
        return True
    return bool(_VERSION_PREFIX_RE.search(line[:start]))


def _mask_prefix_len(mask: str) -> int | None:
    if is_subnet_mask(mask):
        return bin(int(ipaddress.IPv4Address(mask))).count("1")
    if is_wildcard_mask(mask):
        return 32 - bin(int(ipaddress.IPv4Address(mask))).count("1")
    return None


def _restore_line(
    line: str,
    line_no: int,
    pattern: re.Pattern[str] | None,
    combined: dict[str, str],
    v4_maps: list[tuple[ipaddress.IPv4Network, ipaddress.IPv4Network]],
    v6_maps: list[tuple[ipaddress.IPv6Network, ipaddress.IPv6Network]],
    v4_pools: list[ipaddress.IPv4Network],
    v6_pools: list[ipaddress.IPv6Network],
    state: dict[str, Any],
) -> str:
    def substitute(match: re.Match[str]) -> str:
        matched = match.group(0)
        replacement = combined.get(matched)
        if replacement is None and ":" in matched:
            try:
                if "/" in matched:
                    canonical = str(ipaddress.IPv6Interface(matched))
                else:
                    canonical = str(ipaddress.IPv6Address(matched))
            except ValueError:
                canonical = None
            if canonical is not None:
                replacement = combined.get(canonical)
        if replacement is not None:
            state["count"] += 1
            return replacement

        is_cidr = "/" in matched
        if is_cidr:
            ip_part, suffix_part = matched.rsplit("/", 1)
            if "." in suffix_part:
                try:
                    prefix_len = _mask_prefix_len(suffix_part)
                except ValueError:
                    prefix_len = None
                if prefix_len is not None:
                    cidr_repl = combined.get(f"{ip_part}/{prefix_len}")
                    if cidr_repl is not None:
                        state["count"] += 1
                        return f"{cidr_repl.rsplit('/', 1)[0]}/{suffix_part}"
                    ip_repl = combined.get(ip_part)
                    if ip_repl is not None:
                        state["count"] += 1
                        return f"{ip_repl}/{suffix_part}"
        address_text = matched.rsplit("/", 1)[0] if is_cidr else matched
        if is_cidr:
            try:
                if ":" in address_text:
                    interface = ipaddress.IPv6Interface(matched)
                else:
                    interface = ipaddress.IPv4Interface(matched)
            except ValueError:
                return matched
            ip: ipaddress.IPv4Address | ipaddress.IPv6Address = interface.ip
        else:
            try:
                ip = ipaddress.ip_address(address_text)
            except ValueError:
                return matched

        if isinstance(ip, ipaddress.IPv4Address):
            if not is_cidr and (
                is_subnet_mask(address_text) or is_wildcard_mask(address_text)
            ):
                return matched
            if is_special_ipv4(ip):
                return matched
            if not is_cidr and _is_version_or_oid(
                line, match.start(), match.end()
            ):
                return matched
        elif is_special_ipv6(ip):
            return matched

        mapping = _find_subnet_mapping(ip, v4_maps, v6_maps)
        if mapping is not None:
            syn_net, real_net = mapping
            reason = _REASON_MAPPED_SUBNET.format(
                syn_net=syn_net.with_prefixlen,
                real_net=real_net.with_prefixlen,
            )
        else:
            if isinstance(ip, ipaddress.IPv4Address):
                in_pool = any(ip in pool for pool in v4_pools)
            else:
                in_pool = any(ip in pool for pool in v6_pools)
            reason = _REASON_SYNTHETIC_POOL if in_pool else _REASON_OUTSIDE_POOLS

        state["new_ips_to_assign"].append(
            {"line": line_no, "ip": matched, "reason": reason}
        )
        return matched

    if pattern is None:
        return line
    return pattern.sub(substitute, line)


def restore_text(text: str, vault: Vault) -> RestoreResult:
    reverse_cidrs = {
        str(k): str(v) for k, v in vault.ip_state.get("reverse_cidrs", {}).items()
    }
    reverse_ips = {
        str(k): str(v) for k, v in vault.ip_state.get("reverse_ips", {}).items()
    }
    token_map = dict(vault.all_reversible_mappings())

    pattern, combined = _build_replacement_pattern(
        reverse_cidrs, reverse_ips, token_map
    )
    v4_maps, v6_maps = _load_subnet_mappings(vault)
    v4_pools, v6_pools = _load_synthetic_pools(vault)

    state: dict[str, Any] = {
        "count": 0,
        "new_ips_to_assign": [],
    }
    redacted_locations: list[dict[str, Any]] = []
    unknown_locations: list[dict[str, Any]] = []
    redacted_tokens: set[str] = set()
    unknown_tokens: set[str] = set()

    output_lines: list[str] = []
    for line_no, raw_line in enumerate(text.splitlines(keepends=True), start=1):
        if raw_line.endswith("\r\n"):
            body, ending = raw_line[:-2], "\r\n"
        elif raw_line.endswith("\n") or raw_line.endswith("\r"):
            body, ending = raw_line[:-1], raw_line[-1]
        else:
            body, ending = raw_line, ""

        restored_body = _restore_line(
            body,
            line_no,
            pattern,
            combined,
            v4_maps,
            v6_maps,
            v4_pools,
            v6_pools,
            state,
        )
        output_lines.append(restored_body + ending)
        context = restored_body.strip()[:160]

        for secret_match in _REDACTED_RE.finditer(restored_body):
            token = secret_match.group(0)
            redacted_tokens.add(token)
            redacted_locations.append(
                {"line": line_no, "token": token, "context": context}
            )

        for placeholder_match in PLACEHOLDER_RE.finditer(body):
            token = placeholder_match.group(0)
            if token.startswith("REDACTED_"):
                continue
            if token in combined or token in vault.placeholder_index:
                continue
            unknown_tokens.add(token)
            unknown_locations.append({"line": line_no, "token": token})

    return RestoreResult(
        text="".join(output_lines),
        replacements_made=state["count"],
        redacted_secrets_untouched=sorted(redacted_tokens),
        unknown_placeholders=sorted(unknown_tokens),
        new_ips_to_assign=state["new_ips_to_assign"],
        redacted_secret_locations=redacted_locations,
        unknown_placeholder_locations=unknown_locations,
    )


def _md_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_restore_report_markdown(
    results_by_file: dict[str, RestoreResult],
) -> str:
    lines: list[str] = ["# ConfCloak Restore Report", ""]

    total_replacements = sum(r.replacements_made for r in results_by_file.values())
    secret_rows: list[tuple[str, dict[str, Any]]] = []
    new_ip_rows: list[tuple[str, dict[str, Any]]] = []
    unknown_rows: list[tuple[str, dict[str, Any]]] = []
    for filename, result in results_by_file.items():
        for item in result.redacted_secret_locations:
            secret_rows.append((filename, item))
        for item in result.new_ips_to_assign:
            new_ip_rows.append((filename, item))
        for item in result.unknown_placeholder_locations:
            unknown_rows.append((filename, item))

    lines.extend(
        [
            "## Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Files restored | {len(results_by_file)} |",
            f"| Replacements made | {total_replacements} |",
            f"| Secrets requiring re-insertion | {len(secret_rows)} |",
            f"| New / untranslated IPs requiring IPAM assignment | {len(new_ip_rows)} |",
            f"| Hallucinated placeholders | {len(unknown_rows)} |",
            "",
            "## Secrets Requiring Re-Insertion",
            "",
        ]
    )
    if secret_rows:
        lines.append(
            "One-way redacted secrets cannot be restored automatically; re-insert them from "
            "the source of truth."
        )
        lines.append("")
        for filename, item in secret_rows:
            lines.append(
                f"- [ ] `{_md_cell(filename)}` line {item['line']} — "
                f"`{_md_cell(item['token'])}`"
            )
        lines.extend(
            [
                "",
                "| File | Line | Token | Redacted Config Line |",
                "| --- | ---: | --- | --- |",
            ]
        )
        for filename, item in secret_rows:
            lines.append(
                f"| {_md_cell(filename)} | {item['line']} | "
                f"{_md_cell(item['token'])} | {_md_cell(item['context'])} |"
            )
    else:
        lines.append("No secrets require re-insertion.")
    lines.extend(
        [
            "",
            "## New / Untranslated IPs Requiring Real IPAM Assignment",
            "",
        ]
    )
    if new_ip_rows:
        lines.append(
            "These AI-proposed IPs/ranges were not in the original mapping and were left "
            "untranslated to avoid IPAM collisions. Check IPAM, choose free real IPs/ranges, "
            "update the restored configs, and tick each item off before lab or production use."
        )
        lines.append("")
        for filename, item in new_ip_rows:
            lines.append(
                f"- [ ] `{_md_cell(filename)}` line {item['line']} — "
                f"`{_md_cell(item['ip'])}` — {_md_cell(item['reason'])}"
            )
        lines.extend(
            [
                "",
                "| File | Line | IP / CIDR | Note |",
                "| --- | ---: | --- | --- |",
            ]
        )
        for filename, item in new_ip_rows:
            lines.append(
                f"| {_md_cell(filename)} | {item['line']} | "
                f"{_md_cell(item['ip'])} | {_md_cell(item['reason'])} |"
            )
    else:
        lines.append("No new or untranslated IPs require IPAM assignment.")
    lines.extend(["", "## Warnings", ""])
    if not unknown_rows:
        lines.append("No warnings.")
    else:
        lines.extend(
            [
                "### Hallucinated / Unknown Placeholders",
                "",
                "| File | Line | Token |",
                "| --- | ---: | --- |",
            ]
        )
        for filename, item in unknown_rows:
            lines.append(
                f"| {_md_cell(filename)} | {item['line']} | "
                f"{_md_cell(item['token'])} |"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
