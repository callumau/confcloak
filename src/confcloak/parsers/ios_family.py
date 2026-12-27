"""Cisco IOS/NX-OS/ASA, Arista, Aruba, Dell OS10, SonicWall, Sophos CLI parser."""

from __future__ import annotations

import re

from confcloak.parsers.base import BUILTIN_ZONES, BaseParser, SanitizeContext
from confcloak.schemas import VendorSchema, load_vendor_schema
from confcloak.secrets import PLACEHOLDER_RE, is_secret_field_name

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


def _map_iface_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_interface(token[1:-1])}{quote}"
    return ctx.map_interface(token)


def _map_secret_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_secret(token[1:-1])}{quote}"
    return ctx.map_secret(token)


_SECRET_VALUE_QUALIFIERS = {
    "0",
    "5",
    "7",
    "8",
    "9",
    "simple",
    "cipher",
    "encrypted",
    "md5",
    "sha",
}


_NTP_SECRET_QUALIFIERS = {
    "0",
    "5",
    "7",
    "8",
    "9",
    "ascii-text",
    "hex",
    "simple",
    "cipher",
    "encrypted",
    "md5",
    "sha",
}
_KEY_STRING_QUALIFIERS = _NTP_SECRET_QUALIFIERS | {"6"}


def _is_secret_qualifier(token: str, qualifiers: set[str]) -> bool:
    lowered = token.lower()
    return (
        lowered in qualifiers
        or re.fullmatch(r"sha\d+", lowered) is not None
    )


def _redact_secret_token_run(
    ctx: SanitizeContext, text: str, qualifiers: set[str]
) -> str:
    def replace_token(match: re.Match[str]) -> str:
        token = match.group(0)
        unquoted = token
        if (
            len(token) >= 2
            and token[0] == token[-1]
            and token[0] in {'"', "'"}
        ):
            unquoted = token[1:-1]
        if PLACEHOLDER_RE.fullmatch(unquoted):
            return token
        if _is_secret_qualifier(unquoted, qualifiers):
            return token
        if unquoted.startswith("#"):
            return token
        return _map_secret_token(ctx, token)

    return _SECRET_TOKEN_RE.sub(replace_token, text)


def _redact_ios_ntp_syntax(ctx: SanitizeContext, line: str) -> str:
    match = re.match(
        r"^(\s*ntp\s+authentication-key\s+\d+\s+(?:md5|sha\S*)\s+)(.*)$",
        line,
        flags=re.IGNORECASE,
    )
    if not match:
        return line
    return match.group(1) + _redact_secret_token_run(
        ctx, match.group(2), _NTP_SECRET_QUALIFIERS
    )


def _redact_secret_tokens(ctx: SanitizeContext, line: str) -> str:
    # NTP key identifiers and BGP route-map community attributes are not secrets.
    if re.match(r"^\s*ntp\s+", line, flags=re.IGNORECASE):
        return line
    if re.match(r"^\s*(?:set|delete|add|remove)\s+community\b", line, flags=re.IGNORECASE):
        return line
    if re.match(r"^\s*(?:ip\s+ospf\s+)?message-digest-key\b", line, flags=re.IGNORECASE):
        return line
    if re.search(r"\bkey-string\b", line, flags=re.IGNORECASE):
        return line
    matches = list(_SECRET_TOKEN_RE.finditer(line))
    replacements: dict[int, str] = {}
    expecting_value = False
    for index, match in enumerate(matches):
        token = match.group(0)
        if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
            unquoted = token[1:-1]
        else:
            unquoted = token
        lowered = unquoted.lower()
        if PLACEHOLDER_RE.fullmatch(unquoted):
            if expecting_value:
                expecting_value = False
            continue
        if not expecting_value:
            if is_secret_field_name(lowered) or lowered == "enc":
                next_lower = ""
                if index + 1 < len(matches):
                    next_token = matches[index + 1].group(0)
                    if (
                        len(next_token) >= 2
                        and next_token[0] == next_token[-1]
                        and next_token[0] in {'"', "'"}
                    ):
                        next_token = next_token[1:-1]
                    next_lower = next_token.lower()
                if index + 1 >= len(matches) or next_lower in _SECRET_STOP_WORDS:
                    replacements[index] = _map_secret_token(ctx, token)
                    continue
                expecting_value = True
            continue
        if lowered in _SECRET_STOP_WORDS:
            expecting_value = False
            continue
        if lowered in _SECRET_VALUE_QUALIFIERS or re.fullmatch(r"sha\d+", lowered):
            continue
        replacements[index] = _map_secret_token(ctx, token)
        expecting_value = False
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
    line = _redact_ios_ntp_syntax(ctx, line)
    if re.match(r"^\s*snmp-server\s+user\b", line, flags=re.IGNORECASE):
        line = re.sub(
            r"(?i)^(\s*snmp-server\s+user\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "USER"),
            line,
        )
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
        rf"^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+"
        rf"(?:(?:0|5|7|8|9)\s+)*)({_VAL})(.*)$",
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
        rf"(?:key-string\s+)?(?:(?:0|5|7|8|9)\s+)*)({_VAL})(.*)$",
        line,
        flags=re.IGNORECASE,
    )
    if match:
        line = (
            match.group(1)
            + _map_secret_token(ctx, match.group(2))
            + match.group(3)
        )
    key_string_match = re.search(
        r"(?i)\bkey-string\b", line
    )
    if key_string_match:
        line = (
            line[: key_string_match.end()]
            + _redact_secret_token_run(
                ctx, line[key_string_match.end() :], _KEY_STRING_QUALIFIERS
            )
        )
    if re.match(r"^\s*snmp-server\s+host\b", line, flags=re.IGNORECASE):
        line = re.sub(
            r"(?i)^(\s*snmp-server\s+host\b.*?\bversion\s+3(?:\s+(?:noauth|auth|priv))?\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "USER"),
            line,
        )
        line = re.sub(
            r"(?i)^(\s*snmp-server\s+host\b.*?\bversion\s+(?:1|2c)\s+)(?!community\b)(\S+)",
            lambda m: m.group(1) + _map_secret_token(ctx, m.group(2)),
            line,
        )
    line = re.sub(
        r"(?i)^(\s*snmp-server\s+group\s+)(\S+)",
        lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
        line,
    )
    line = re.sub(
        r"(?i)^(\s*snmp-server\s+view\s+)(\S+)",
        lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
        line,
    )
    return line


_SCHEMA_TOKEN_RE = re.compile(
    r'"[^"\n]*"|\'[^\'\n]*\'|\[|\]|\{|\}|[^\s;]+|;'
)
_SCHEMA_STOP_WORDS = _SECRET_STOP_WORDS | {
    "both",
    "input",
    "output",
    "import",
    "export",
    "enable",
    "disable",
    "default",
    "static",
    "dynamic",
    "match",
    "set",
    "add",
    "remove",
    "delete",
    "name",
    "address",
    "port",
    "protocol",
    "timeout",
    "privilege",
    "level",
    "role",
    "view",
    "group",
    "acl",
    "ipv6",
    "on",
    "off",
    "service-type",
    "access-class",
    "eq",
    "range",
    "then",
    "else",
    "generate",
    "chain",
    "ring",
    "pair",
    "vrf",
    "interface",
    "vlan",
    "zone",
    "security",
    "rule",
    "rules",
    "application",
    "any",
    "all",
    "none",
}


def _map_schema_value(
    ctx: SanitizeContext, token: str, category: str
) -> str:
    unquoted = token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        unquoted = token[1:-1]
    if category == "DESC":
        if not ctx.config.redact_comments:
            return token
        return _map_text(ctx, token, "DESC", remember=False)
    if category == "BANNER":
        if not ctx.config.redact_banners:
            return token
        return _map_text(ctx, token, "BANNER", remember=False)
    if category == "VLAN":
        if not ctx.config.redact_vlans:
            return token
        return _map_token(ctx, token, "VLAN", remember=False)
    if category == "IFACE":
        return _map_iface_token(ctx, token)
    if category == "ASN":
        if not ctx.config.redact_asns:
            return token
        if re.fullmatch(r"\d+(?:\.\d+)?", unquoted):
            quote = token[0] if unquoted != token else ""
            return f"{quote}{ctx.map_asn(unquoted)}{quote}"
        return token
    return _map_token(ctx, token, category, remember=False)


def _apply_schema_identifiers(
    ctx: SanitizeContext, schema: VendorSchema, line: str
) -> str:
    matches = list(_SCHEMA_TOKEN_RE.finditer(line))
    replacements: dict[int, str] = {}
    consumed: set[int] = set()
    for index, match in enumerate(matches):
        if index in consumed:
            continue
        token = match.group(0)
        if token in {"[", "]", "{", "}", ";"}:
            continue
        if len(token) >= 2 and token[0] in {'"', "'"} and token[-1] == token[0]:
            continue
        category = schema.identifier_category(token)
        if category is None:
            continue
        next_index = index + 1
        while (
            next_index < len(matches)
            and matches[next_index].group(0) in {"[", "]", "{", "}", ";", ","}
        ):
            next_index += 1
        if next_index >= len(matches):
            continue
        next_token = matches[next_index].group(0)
        next_unquoted = next_token
        if (
            len(next_token) >= 2
            and next_token[0] == next_token[-1]
            and next_token[0] in {'"', "'"}
        ):
            next_unquoted = next_token[1:-1]
        if next_token != "[" and (
            next_unquoted.lower() in _SCHEMA_STOP_WORDS
            or is_secret_field_name(next_unquoted)
        ):
            continue
        if next_token == "[":
            cursor = next_index + 1
            while cursor < len(matches) and matches[cursor].group(0) != "]":
                if cursor not in consumed:
                    tok = matches[cursor].group(0)
                    tok_unquoted = tok
                    if (
                        len(tok) >= 2
                        and tok[0] == tok[-1]
                        and tok[0] in {'"', "'"}
                    ):
                        tok_unquoted = tok[1:-1]
                    if (
                        tok not in _SCHEMA_STOP_WORDS
                        and not is_secret_field_name(tok_unquoted)
                    ):
                        replacements[cursor] = _map_schema_value(ctx, tok, category)
                    consumed.add(cursor)
                cursor += 1
            consumed.add(next_index)
            if cursor < len(matches):
                consumed.add(cursor)
        elif next_index not in consumed:
            replacements[next_index] = _map_schema_value(ctx, next_token, category)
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
        elif lead.startswith("\x03"):
            delimiter = "\x03"
            after = lead[1:]
        else:
            delimiter = lead[:1]
            after = lead[1:]
        closers = ("^C", "\x03") if delimiter == "^C" else (delimiter,)

        def find_closer(segment: str) -> int:
            positions = [pos for closer in closers if (pos := segment.find(closer)) != -1]
            return min(positions) if positions else -1

        closing = find_closer(after)
        next_index = index + 1
        if closing != -1:
            content = after[:closing]
        else:
            pieces = [after]
            while next_index < len(lines):
                found = find_closer(lines[next_index])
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

            return GenericParser()._sanitize_xml(text, ctx)

        schema = load_vendor_schema("cisco")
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
                r"^(\s*)(!|#+|//|:)([ \t]*)(.*?)\s*$", raw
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
            if top_level:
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
                host_token = match.group(2)
                host_unquoted = host_token
                if (
                    len(host_token) >= 2
                    and host_token[0] == host_token[-1]
                    and host_token[0] in {'"', "'"}
                ):
                    host_unquoted = host_token[1:-1]
                if not is_secret_field_name(host_unquoted):
                    line = (
                        match.group(1)
                        + _map_token(ctx, host_token, "HOST")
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
                domain_token = match.group(2)
                domain_unquoted = domain_token
                if (
                    len(domain_token) >= 2
                    and domain_token[0] == domain_token[-1]
                    and domain_token[0] in {'"', "'"}
                ):
                    domain_unquoted = domain_token[1:-1]
                if not is_secret_field_name(domain_unquoted):
                    line = (
                        match.group(1)
                        + _map_token(ctx, domain_token, "FQDN")
                        + match.group(3)
                    )

            line = re.sub(
                rf"(?i)(\b(?:source-interface|update-source|out-interface|in-interface)\s+)"
                rf"({_VAL})",
                lambda m: m.group(1) + _map_iface_token(ctx, m.group(2)),
                line,
            )
            line = re.sub(
                rf"(?i)(?<![\w-])(interface\s+)({_VAL})",
                lambda m: m.group(1) + _map_iface_token(ctx, m.group(2)),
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
            def _map_route_iface(match: re.Match[str]) -> str:
                token = match.group(2)
                unquoted = (
                    token[1:-1]
                    if len(token) >= 2
                    and token[0] == token[-1]
                    and token[0] in {'"', "'"}
                    else token
                )
                if unquoted.lower() in BUILTIN_ZONES:
                    mapped = _map_token(ctx, token, "ZONE")
                else:
                    mapped = _map_iface_token(ctx, token)
                return match.group(1) + mapped + match.group(3)

            line = re.sub(
                rf"(?i)(^\s*(?:management-access|route)\s+)({_VAL})(.*)$",
                _map_route_iface,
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

            line = re.sub(
                rf"(?i)(\b(?:ip\s+access-group|access-group|access-class)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
            )
            line = re.sub(
                rf"(?i)(\bservice-policy\s+(?:input|output)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
            )
            line = re.sub(
                rf"(?i)(\bip\s+policy\s+route-map\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
                line,
            )
            line = re.sub(
                rf"(?i)(\bcrypto\s+pki\s+trustpoint\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\bcrypto\s+ikev2\s+(?:keyring|profile|policy)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\bcrypto\s+ipsec\s+(?:transform-set|profile)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\baaa\s+group\s+server\s+(?:tacacs\+|radius)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\baaa-server\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\b(?:tacacs|radius)\s+server\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )
            line = re.sub(
                rf"(?i)(\b(?:ip\s+route|router\s+ospf\s+\d+)\s+vrf\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "VRF"),
                line,
            )
            line = re.sub(
                rf"(?i)(\b(?:network-object\s+object|group-object)\s+)({_VAL})",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                line,
            )

            line = _redact_ios_secret_syntax(ctx, line)
            line = _redact_secret_tokens(ctx, line)
            line = _apply_schema_identifiers(ctx, schema, line)
            line = ctx.scrub_quoted_strings(line)
            line = ctx.replace_known_symbols(line)
            line = ctx.scrub_inline_tokens(line)
            output.append(line)
            index += 1

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
