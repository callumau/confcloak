"""Cisco IOS/NX-OS/ASA, Arista, Aruba, Dell OS10, SonicWall, Sophos CLI parser."""

from __future__ import annotations

import re

from confcloak.parsers.base import BaseParser, SanitizeContext
from confcloak.secrets import is_secret_field_name

_VAL = r'(?:"[^"]*"|\'[^\']*\'|\S+)'
_SECRET_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
_SECRET_STOP_WORDS = {
    "address",
    "host",
    "netmask",
    "mask",
    "port",
    "protocol",
    "timeout",
    "privilege",
    "role",
    "view",
    "group",
    "acl",
    "ipv6",
    "on",
    "off",
    "local",
    "remote",
    "service-type",
    "level",
    "access-class",
    "in",
    "out",
    "ro",
    "rw",
    "read-only",
    "read-write",
    "source",
    "destination",
    "destination-port",
    "eq",
    "range",
    "then",
    "else",
    "generate",
    "chain",
    "ring",
    "pair",
    ";",
    "|",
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


def _map_secret_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_secret(token[1:-1])}{quote}"
    return ctx.map_secret(token)


def _redact_secret_tokens(ctx: SanitizeContext, line: str) -> str:
    matches = list(_SECRET_TOKEN_RE.finditer(line))
    keyword_index: int | None = None
    for index, match in enumerate(matches):
        token = match.group(0)
        if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
            unquoted = token[1:-1]
        else:
            unquoted = token
        lowered = unquoted.lower()
        if is_secret_field_name(lowered) or lowered == "enc":
            keyword_index = index
            break
    if keyword_index is None:
        return line

    replacements: dict[int, str] = {}
    token_index = 0
    stopped = False
    for index in range(keyword_index + 1, len(matches)):
        token = matches[index].group(0)
        if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
            unquoted = token[1:-1]
        else:
            unquoted = token
        lower = unquoted.lower()
        if stopped:
            continue
        if token_index == 0 and lower in _SECRET_STOP_WORDS:
            return line
        if lower in _SECRET_STOP_WORDS:
            stopped = True
            continue
        replacements[index] = _map_secret_token(ctx, token)
        token_index += 1
    if not replacements:
        return line

    parts: list[str] = []
    last = 0
    for index, match in enumerate(matches):
        if index in replacements:
            parts.append(line[last:match.start()])
            parts.append(replacements[index])
            last = match.end()
    parts.append(line[last:])
    return "".join(parts)


def _redact_ios_secret_syntax(ctx: SanitizeContext, line: str) -> str:
    if re.match(r"^\s*snmp-server\s+user\b", line, flags=re.IGNORECASE):
        line = re.sub(
            rf"(?i)(\bauth\s+)({_VAL})(\s+)({_VAL})",
            lambda m: (
                m.group(1)
                + m.group(2)
                + m.group(3)
                + _map_secret_token(ctx, m.group(4))
            ),
            line,
        )
        line = re.sub(
            rf"(?i)(\bpriv\s+)({_VAL})((?:\s+\d+)?\s+)({_VAL})",
            lambda m: (
                m.group(1)
                + m.group(2)
                + m.group(3)
                + _map_secret_token(ctx, m.group(4))
            ),
            line,
        )
    match = re.match(
        rf"^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+)"
        rf"(?:(?:0|7|8|9)\s+)?({_VAL})(.*)$",
        line,
        flags=re.IGNORECASE,
    )
    if match:
        line = (
            match.group(1)
            + _map_secret_token(ctx, match.group(2))
            + match.group(3)
        )
    match = re.match(
        rf"^(\s*standby\s+\S+\s+authentication\s+(?:md5\s+)?"
        rf"(?:key-string\s+)?)(?:(?:0|7|8|9)\s+)?({_VAL})(.*)$",
        line,
        flags=re.IGNORECASE,
    )
    if match:
        line = (
            match.group(1)
            + _map_secret_token(ctx, match.group(2))
            + match.group(3)
        )
    line = re.sub(
        rf"(?i)(\bkey-string\s+)(?:(?:0|7|8|9|md5|sha\S*)\s+)?({_VAL})",
        lambda m: m.group(1) + _map_secret_token(ctx, m.group(2)),
        line,
    )
    return line


class IosFamilyParser(BaseParser):
    """Parser for IOS-family and CLI-driven enterprise network devices."""

    name = "ios_family"

    def _consume_banner(
        self,
        lines: list[str],
        index: int,
        ctx: SanitizeContext,
    ) -> tuple[str, int]:
        raw = lines[index]
        match = re.match(r"^(\s*)banner\s+(\S+)(?:\s+(.*))?$", raw, flags=re.IGNORECASE)
        if not match:
            return raw, index + 1
        indent, banner_type, rest = match.group(1), match.group(2), match.group(3) or ""
        if not rest.strip():
            return raw, index + 1
        lead = rest.lstrip()
        if lead.startswith("^") and len(lead) >= 2:
            delimiter = lead[:2]
            after = lead[2:]
        else:
            delimiter = lead[:1]
            after = lead[1:]
        content = after
        closing = after.find(delimiter)
        next_index = index + 1
        if closing != -1:
            content = after[:closing]
        else:
            pieces = [after]
            while next_index < len(lines):
                found = lines[next_index].find(delimiter)
                if found != -1:
                    pieces.append(lines[next_index][:found])
                    next_index += 1
                    break
                pieces.append(lines[next_index])
                next_index += 1
            content = "\n".join(pieces)
        if not ctx.config.redact_banners:
            # Preserve all original lines in the banner block.
            return "\n".join(lines[index:next_index]), next_index
        placeholder = ctx.map_entity("BANNER", content, remember=False)
        return f"{indent}banner {banner_type} {delimiter}{placeholder}{delimiter}", next_index

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        text = ctx.scrub_pem_blocks(text)
        if text.lstrip().startswith("<"):
            from confcloak.parsers.generic import GenericParser

            return GenericParser().sanitize(text, ctx)

        lines = text.splitlines()
        output: list[str] = []
        in_vlan = False
        index = 0
        while index < len(lines):
            raw = lines[index]
            stripped = raw.strip()

            if not stripped:
                output.append(ctx.scrub_inline_tokens(raw))
                index += 1
                continue

            if re.match(r"^\s*banner\s+", raw, flags=re.IGNORECASE):
                banner_line, next_index = self._consume_banner(lines, index, ctx)
                output.append(ctx.scrub_inline_tokens(banner_line))
                index = next_index
                continue

            comment_match = re.match(
                r"^(\s*)(!|#+|//)([ \t]*)(.*?)\s*$", raw
            )
            if comment_match:
                in_vlan = False
                indent, prefix, sep, body = (
                    comment_match.group(1),
                    comment_match.group(2),
                    comment_match.group(3),
                    comment_match.group(4),
                )
                if body and ctx.config.redact_comments:
                    mapped_body = ctx.map_entity("DESC", body, remember=False)
                    comment_line = f"{indent}{prefix}{sep}{mapped_body}"
                else:
                    comment_line = ctx.scrub_inline_tokens(raw)
                    comment_line = ctx.scrub_quoted_strings(comment_line)
                output.append(comment_line)
                index += 1
                continue

            top_level = not raw.startswith((" ", "\t"))
            if top_level and top_level:
                if re.match(r"^vlan\s+\S+", stripped, flags=re.IGNORECASE):
                    in_vlan = True
                else:
                    in_vlan = False

            line = raw

            match = re.match(
                rf"^(\s*(?:(?:set|system)\s+)?"
                rf"(?:hostname|firewall-name|system-name)\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "HOST")
                    + match.group(3)
                )

            match = re.match(
                rf"^(\s*(?:(?:set|system)\s+)?"
                rf"(?:ip\s+domain-name|ip\s+domain\s+name|domain-name|domainname"
                rf"|domain)\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "FQDN")
                    + match.group(3)
                )

            line = re.sub(
                rf"(?i)(\b(?:source-interface|update-source|out-interface|in-interface)\s+)"
                rf"({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "IFACE"),
                line,
            )
            line = re.sub(
                rf"(?i)(?<![\w-])(interface\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "IFACE"),
                line,
            )

            def _map_nat_ifaces(match: re.Match[str]) -> str:
                inner = match.group(1)
                parts = inner.split(",")
                mapped_parts = [
                    ctx.map_interface(part.strip()) if part.strip() else part
                    for part in parts
                ]
                return "nat (" + ",".join(mapped_parts) + ")"

            line = re.sub(
                r"(?i)\bnat\s*\(([^)]+)\)", _map_nat_ifaces, line
            )
            line = re.sub(
                rf"(?i)(^\s*(?:management-access|route)\s+)({_VAL})(.*)$",
                lambda m: m.group(1)
                + _map_token(ctx, m.group(2), "IFACE")
                + m.group(3),
                line,
            )

            if ctx.config.redact_comments:
                line = re.sub(
                    r"(?i)(\b(?:description|remark)\s+)(.+?)\s*$",
                    lambda m: m.group(1) + _map_text(ctx, m.group(2), "DESC"),
                    line,
                )

            if in_vlan:
                match = re.match(r"^(\s*name\s+)(.+?)\s*$", line, flags=re.IGNORECASE)
                if match and ctx.config.redact_vlans:
                    line = match.group(1) + _map_text(ctx, match.group(2), "VLAN")

            match = re.match(r"^(\s*vlan\s+)(\S+)(.*)$", line, flags=re.IGNORECASE)
            if match and ctx.config.redact_vlan_ids:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "VLAN")
                    + match.group(3)
                )

            match = re.match(
                rf"^(\s*(?:vrf\s+definition|vrf\s+instance|vrf\s+context|ip\s+vrf)\s+)"
                rf"({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "VRF")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*vrf\s+(?:member|forwarding)\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "VRF")
                    + match.group(3)
                )

            match = re.match(rf"^(\s*nameif\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE)
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "ZONE")
                    + match.group(3)
                )

            match = re.match(
                rf"^(\s*object\s+network\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*object\s+service\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "SVC")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*object-group\s+(?:network|ip\s+address|ipv6\s+address)\s+)"
                rf"({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*object-group\s+service\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "SVC")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*netdestination\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*address-object\s+(?:(?:ipv4|ipv6|network|range|host|mac|fqdn)\s+)?)"
                rf"({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*service-object\s+(?:(?:tcp|udp|ip|icmp|ipv6)\s+)?)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "SVC")
                    + match.group(3)
                )

            match = re.match(
                r"^(\s*(?:ip\s+)?access-list(?:\s+(?:extended|standard|ipv4|ipv6|mac|ethernet))?\s+)"
                rf"({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*access-rule\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*nat-policy\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*zone\s+security\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "ZONE")
                    + match.group(3)
                )

            match = re.match(
                rf"^(\s*wlan\s+ssid-profile\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            line = re.sub(
                rf"(\bessid\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
                flags=re.IGNORECASE,
            )

            match = re.match(rf"^(\s*tunnel-group\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE)
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(rf"^(\s*route-map\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE)
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*(?:ip\s+)?prefix-list\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )

            match = re.match(
                rf"^(\s*class-map\s+(?:.*\s)?)({_VAL})(\s*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*policy-map\s+(?:.*\s)?)({_VAL})(\s*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*crypto\s+map\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "POL")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*ip\s+nat\s+pool\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*ip\s+dhcp\s+pool\s+)({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "OBJ")
                    + match.group(3)
                )

            match = re.match(r"^(\s*router\s+bgp\s+)(\d+)(.*)$", line, flags=re.IGNORECASE)
            if match:
                line = (
                    match.group(1)
                    + ctx.map_asn(match.group(2))
                    + match.group(3)
                )
            line = re.sub(
                r"(\b(?:remote-as|local-as|peer-as)\s+)(\d+)",
                lambda m: m.group(1) + ctx.map_asn(m.group(2)),
                line,
                flags=re.IGNORECASE,
            )

            match = re.match(
                r"^(\s*(?:user\s+add|add\s+user)\s+)"
                rf"({_VAL})(.*)$",
                line,
                flags=re.IGNORECASE,
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "USER")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*username\s+)({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "USER")
                    + match.group(3)
                )
            match = re.match(
                rf"^(\s*user\s+(?!add\b))({_VAL})(.*)$", line, flags=re.IGNORECASE
            )
            if match:
                line = (
                    match.group(1)
                    + _map_token(ctx, match.group(2), "USER")
                    + match.group(3)
                )

            match = re.match(
                r"^(\s*snmp-server\s+(?:location|contact)\s+)(.+?)\s*$",
                line,
                flags=re.IGNORECASE,
            )
            if match and ctx.config.redact_comments:
                line = (
                    match.group(1)
                    + _map_text(ctx, match.group(2), "DESC")
                )

            line = _redact_ios_secret_syntax(ctx, line)
            line = _redact_secret_tokens(ctx, line)
            line = ctx.replace_known_symbols(line)
            line = ctx.scrub_inline_tokens(line)
            line = ctx.scrub_quoted_strings(line)
            output.append(line)
            index += 1

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
