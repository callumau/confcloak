"""Huawei VRP/USG/CloudEngine and HPE/H3C Comware parser."""

from __future__ import annotations

import re

from confcloak.parsers.base import BaseParser, SanitizeContext
from confcloak.secrets import is_secret_field_name

_TOKEN_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|[^\s;]+|;')
_SECRET_QUALIFIERS = {
    "0",
    "5",
    "7",
    "8",
    "9",
    "read",
    "write",
    "readonly",
    "readwrite",
    "read-only",
    "read-write",
    "ro",
    "rw",
    "cipher",
    "simple",
    "irreversible-cipher",
    "encrypted",
    "md5",
    "sha",
}


def _map_token(
    ctx: SanitizeContext,
    token: str,
    category: str,
    *,
    remember: bool = True,
) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_entity(category, token[1:-1], remember=remember)}{quote}"
    return ctx.map_entity(category, token, remember=remember)


def _map_text(
    ctx: SanitizeContext,
    value: str,
    category: str,
    *,
    remember: bool = False,
) -> str:
    stripped = value.strip()
    if not stripped:
        return value
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return f'"{ctx.map_entity(category, stripped[1:-1], remember=remember)}"'
    return ctx.map_entity(category, stripped, remember=remember)


def _map_secret_text(ctx: SanitizeContext, value: str) -> str:
    stripped = value.strip()
    if not stripped:
        return value
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return f'"{ctx.map_secret(stripped[1:-1])}"'
    return ctx.map_secret(stripped)


def _map_secret_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_secret(token[1:-1])}{quote}"
    return ctx.map_secret(token)


def _section_for(line: str) -> str:
    stripped = line.strip()
    lower = stripped.lower()
    if re.match(r"^interface\s+", lower):
        return "interface"
    if re.match(r"^vlan\s+\d+", lower):
        return "vlan"
    if re.match(r"^acl\b", lower):
        return "acl"
    if re.match(r"^(?:ip\s+)?address-set\b", lower) or lower.startswith(
        "object-group ip address"
    ):
        return "address-set"
    if re.match(r"^object-group\s+service\b", lower) or lower.startswith("service-set "):
        return "service"
    if re.match(r"^security-policy\b", lower) or lower.startswith("policy-policy "):
        return "security-policy"
    if lower.startswith("ip vpn-instance ") or lower.startswith("vpn-instance "):
        return "vpn"
    if re.match(r"^bgp\s+\d+", lower):
        return "bgp"
    if lower == "aaa" or lower.startswith("aaa "):
        return "aaa"
    if re.match(r"^snmp-agent\b", lower):
        return "snmp"
    if lower.startswith("ike peer "):
        return "ike"
    if lower.startswith("header "):
        return "header"
    if lower.startswith("security-zone") or lower.startswith("zone-pair"):
        return "zone"
    return ""


class HuaweiComwareParser(BaseParser):
    """Parser covering Huawei VRP/USG and HPE/H3C Comware syntax."""

    name = "huawei_comware"

    def _redact_secrets(self, line: str, ctx: SanitizeContext) -> str:
        matches = list(_TOKEN_RE.finditer(line))
        replacements: dict[int, str] = {}
        consumed: set[int] = set()
        for index, match in enumerate(matches):
            token = match.group(0)
            if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
                unquoted = token[1:-1]
            else:
                unquoted = token
            if not is_secret_field_name(unquoted):
                continue
            next_index = index + 1
            while next_index < len(matches):
                next_token = matches[next_index].group(0).lower()
                if next_token in _SECRET_QUALIFIERS:
                    next_index += 1
                    continue
                break
            if next_index < len(matches) and next_index not in consumed:
                replacements[next_index] = _map_secret_token(
                    ctx, matches[next_index].group(0)
                )
                consumed.add(next_index)

        if not replacements:
            return line
        parts: list[str] = []
        last = 0
        for index, match in enumerate(matches):
            if index in replacements:
                parts.append(line[last : match.start()])
                parts.append(replacements[index])
                last = match.end()
        parts.append(line[last:])
        return "".join(parts)

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        text = ctx.scrub_pem_blocks(text)
        lines = text.splitlines()
        output: list[str] = []
        section = ""
        in_header_banner = False
        banner_indent = ""

        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                if not raw.startswith((" ", "\t")):
                    section = ""
                if stripped.startswith("#"):
                    comment_match = re.match(r"^(\s*#+[ \t]*)(.*?)\s*$", raw)
                    if (
                        comment_match
                        and comment_match.group(2)
                        and ctx.config.redact_comments
                    ):
                        output.append(
                            comment_match.group(1)
                            + ctx.map_entity(
                                "DESC", comment_match.group(2), remember=False
                            )
                        )
                    else:
                        output.append(ctx.scrub_inline_tokens(raw))
                else:
                    output.append(ctx.scrub_inline_tokens(raw))
                continue

            if in_header_banner:
                if stripped in {"#", "exit-view", "return", "quit"}:
                    in_header_banner = False
                    output.append(raw)
                    continue
                placeholder = ctx.map_entity("BANNER", stripped, remember=False)
                output.append(f"{banner_indent}{placeholder}")
                continue

            if not raw.startswith((" ", "\t")):
                new_section = _section_for(raw)
                section = new_section

            line = raw

            # hostname / sysname
            match = re.match(r"^(\s*)sysname\s+(.+?)\s*$", line)
            if match:
                value = match.group(2)
                line = f"{match.group(1)}sysname {_map_text(ctx, value, 'HOST', remember=True)}"

            # description
            match = re.match(r"^(\s*)description\s+(.+?)\s*$", line)
            if match and ctx.config.redact_comments:
                line = (
                    f"{match.group(1)}description "
                    f"{_map_text(ctx, match.group(2), 'DESC')}"
                )

            # interface names
            match = re.match(r"^(\s*interface\s+)(\S+)(.*)$", line)
            if match:
                iface = ctx.map_interface(match.group(2))
                line = f"{match.group(1)}{iface}{match.group(3)}"

            line = re.sub(
                r"(?i)(\broute-policy\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
            )
            line = re.sub(
                r"(?i)(\bip\s+ip-prefix\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                r"(?i)(\bike\s+peer\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                r"(?i)(\bipsec\s+policy\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
            )

            # vlan name under vlan section
            if section == "vlan":
                match = re.match(r"^(\s*)name\s+(.+?)\s*$", line)
                if match and ctx.config.redact_vlans:
                    line = (
                        f"{match.group(1)}name "
                        f"{_map_text(ctx, match.group(2), 'VLAN', remember=True)}"
                    )

            # vlan id
            match = re.match(r"^(\s*vlan\s+)(\d+)(.*)$", line)
            if match and ctx.config.redact_vlan_ids:
                line = (
                    f"{match.group(1)}{ctx.map_entity('VLAN', match.group(2))}"
                    f"{match.group(3)}"
                )

            # VRF / vpn-instance
            match = re.match(r"^(\s*(?:ip\s+)?vpn-instance\s+)(\S+)(.*)$", line)
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'VRF')}"
                    f"{match.group(3)}"
                )
            line = re.sub(
                r"(\bip\s+binding\s+vpn-instance\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "VRF"),
                line,
            )

            # ACL name
            line = re.sub(
                r"(\bacls?\b[^#\n]*?\bname\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
                flags=re.IGNORECASE,
            )

            # Security policy names.
            match = re.match(
                r"^(\s*security-policy\s+)(\S+)(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'POL')}"
                    f"{match.group(3)}"
                )

            # Security policy rule names.
            match = re.match(
                r"^(\s*rule\s+(?:\d+\s+)?name\s+)(\S+)(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'RULE')}"
                    f"{match.group(3)}"
                )

            # Address objects / address sets.
            match = re.match(
                r"^(\s*(?:ip\s+)?(?:address-set|address-group)\s+)(\S+)(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'OBJ')}"
                    f"{match.group(3)}"
                )
            match = re.match(
                r"^(\s*object-group\s+ip(?:v6)?\s+address\s+)(\S+)(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'OBJ')}"
                    f"{match.group(3)}"
                )
            line = re.sub(
                r"(\b(?:source|destination)-address\s+(?:address-set|address-group)\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
                flags=re.IGNORECASE,
            )

            # Service objects / service sets.
            match = re.match(
                r"^(\s*(?:service-set|object-group\s+service)\s+)(\S+)(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'SVC')}"
                    f"{match.group(3)}"
                )

            # Zones.
            match = re.match(
                r"^(\s*(?:source-zone|destination-zone|security-zone)(?:\s+name)?\s+)(.+)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                mapped_zones = " ".join(
                    _map_token(ctx, token, "ZONE")
                    for token in match.group(2).split()
                )
                line = f"{match.group(1)}{mapped_zones}"
            if re.match(r"^\s*zone-pair\b", line, flags=re.IGNORECASE):
                line = re.sub(
                    r"(\b(?:source|destination)\s+)(\S+)",
                    lambda m: m.group(1) + _map_token(ctx, m.group(2), "ZONE"),
                    line,
                    flags=re.IGNORECASE,
                )

            # Local users.
            match = re.match(
                r"^(\s*(?:local-user|username)\s+)(\S+)(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    f"{match.group(1)}{_map_token(ctx, match.group(2), 'USER')}"
                    f"{match.group(3)}"
                )

            # SNMP contact/location.
            match = re.match(
                r"^(\s*snmp-agent\s+sys-info\s+(?:contact|location)\s+)(.+?)\s*$",
                line,
                flags=re.IGNORECASE,
            )
            if match and ctx.config.redact_comments:
                line = (
                    f"{match.group(1)}"
                    f"{_map_text(ctx, match.group(2), 'DESC')}"
                )

            # BGP ASNs.
            match = re.match(r"^(\s*bgp\s+)(\d+)(.*)$", line, flags=re.IGNORECASE)
            if match:
                line = f"{match.group(1)}{ctx.map_asn(match.group(2))}{match.group(3)}"
            line = re.sub(
                r"(\b(?:as-number|peer-as|autonomous-system)\s+)(\S+)",
                lambda m: (
                    m.group(1) + ctx.map_asn(m.group(2))
                    if re.fullmatch(r"\d+(?:\.\d+)?", m.group(2))
                    else m.group(0)
                ),
                line,
                flags=re.IGNORECASE,
            )

            # Header login/shell banners.
            match = re.match(
                r"^(\s*header\s+(?:login|shell)\b(?:\s+(?:information|info))?\s*)(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                rest = match.group(2).strip()
                if rest:
                    if ctx.config.redact_banners:
                        line = (
                            f"{match.group(1)}"
                            f"{_map_text(ctx, rest, 'BANNER')}"
                        )
                    else:
                        line = raw
                else:
                    in_header_banner = True
                    banner_indent = match.group(1).rstrip() + " "
                    line = match.group(1).rstrip()

            line = self._redact_secrets(line, ctx)

            line = ctx.replace_known_symbols(line)
            line = ctx.scrub_inline_tokens(line)
            line = ctx.scrub_quoted_strings(line)
            output.append(line)

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
