"""Curly-brace hierarchical configuration parser."""

from __future__ import annotations

import re

from confcloak.parsers.base import BaseParser, SanitizeContext
from confcloak.schemas import VendorSchema, load_vendor_schema
from confcloak.secrets import PLACEHOLDER_RE, is_secret_field_name

_F5_MARKER_RE = re.compile(
    r"(?mi)^\s*(?:ltm\s+\w+|sys\s+global-settings|cm\s+device|net\s+(?:self|vlan|route)\b"
    r"|auth\s+user\b|imish\b)|/Common/"
)
_F5_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/-])/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.:%-]+)"
)
_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
_SIMPLE_TOKEN_RE = re.compile(r'^(?:"[^"]+"|\'[^\']+\'|[A-Za-z0-9_.:/-]+)$')

_NON_BLOCK_KEYWORDS = {
    "security",
    "rules",
    "rulebase",
    "vsys",
    "address",
    "address-book",
    "address-group",
    "service",
    "zone",
    "zones",
    "policies",
    "policy",
    "policy-options",
    "protocols",
    "interfaces",
    "system",
    "firewall",
    "login",
    "bgp",
    "group",
    "match",
    "then",
    "source",
    "destination",
    "application",
    "from",
    "to",
    "members",
    "profiles",
    "config",
    "devices",
    "security-zone",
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


def _map_secret_value(ctx: SanitizeContext, value: str) -> str:
    stripped = value.strip()
    if not stripped:
        return value
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return f'"{ctx.map_secret(stripped[1:-1])}"'
    if len(stripped) >= 2 and stripped[0] == "'" and stripped[-1] == "'":
        return f"'{ctx.map_secret(stripped[1:-1])}'"
    return ctx.map_secret(stripped)


def _map_secret_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_secret(token[1:-1])}{quote}"
    return ctx.map_secret(token)


_BRACE_SECRET_QUALIFIERS = {
    "0",
    "5",
    "7",
    "8",
    "9",
    "ascii-text",
    "hex",
    "cipher",
    "encrypted",
    "simple",
    "irreversible-cipher",
    "md5",
    "sha",
}


def _map_secret_rest(ctx: SanitizeContext, rest: str) -> str:
    match = re.match(
        r"^(\s*(?:(?:0|5|7|8|9|ascii-text|hex|cipher|encrypted|simple"
        r"|irreversible-cipher|md5|sha\S*)\s+)*)(.+?)\s*$",
        rest,
        flags=re.IGNORECASE,
    )
    if not match:
        return _map_secret_value(ctx, rest)
    return match.group(1) + _map_secret_value(ctx, match.group(2))


def _map_iface_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_interface(token[1:-1])}{quote}"
    return ctx.map_interface(token)


def _tokenize(value: str) -> list[str]:
    return [token for token in _TOKEN_RE.findall(value) if token not in {"[", "]"}]


def _map_token_list(
    ctx: SanitizeContext,
    value: str,
    category: str,
    *,
    keep_keywords: bool = False,
) -> str:
    tokens = _TOKEN_RE.findall(value)
    mapped: list[str] = []
    for token in tokens:
        if token in {"[", "]"}:
            mapped.append(token)
            continue
        quoted = (
            len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}
        )
        inner = token[1:-1] if quoted else token
        if keep_keywords and inner.lower() in {"any", "all", "none"}:
            mapped.append(token)
            continue
        mapped.append(_map_token(ctx, token, category))
    return " ".join(mapped)


def _redact_leading_rest_secret(ctx: SanitizeContext, rest: str) -> str | None:
    match = re.match(r"^(\s*)(\"[^\"]*\"|'[^']*'|\S+)(.*)$", rest)
    if not match:
        return None
    keyword_token = match.group(2)
    unquoted = keyword_token
    if (
        len(keyword_token) >= 2
        and keyword_token[0] == keyword_token[-1]
        and keyword_token[0] in {'"', "'"}
    ):
        unquoted = keyword_token[1:-1]
    if not is_secret_field_name(unquoted):
        return None
    tail = match.group(3)
    tail_match = re.match(r"^(\s+)(.*)$", tail)
    if tail_match is None or not tail_match.group(2).strip():
        return rest
    return (
        match.group(1)
        + keyword_token
        + tail_match.group(1)
        + _map_secret_rest(ctx, tail_match.group(2))
    )


def _map_schema_statement_value(
    ctx: SanitizeContext, rest: str, category: str
) -> str:
    leading_secret = _redact_leading_rest_secret(ctx, rest)
    if leading_secret is not None:
        return leading_secret
    stripped = rest.strip()
    if not stripped:
        return rest
    unquoted = stripped
    if (
        len(stripped) >= 2
        and stripped[0] == stripped[-1]
        and stripped[0] in {'"', "'"}
    ):
        unquoted = stripped[1:-1]
    if PLACEHOLDER_RE.fullmatch(unquoted):
        return rest
    if category == "DESC":
        if not ctx.config.redact_comments:
            return rest
        return _map_text(ctx, rest, "DESC")
    if category == "BANNER":
        if not ctx.config.redact_banners:
            return rest
        return _map_text(ctx, rest, "BANNER")
    if category == "VLAN":
        if not ctx.config.redact_vlans:
            return rest
        return _map_text(ctx, rest, "VLAN")
    if category == "IFACE":
        if not ctx.config.redact_interface_names:
            return rest
        return _map_iface_token(ctx, stripped)
    if category == "ASN":
        if not ctx.config.redact_asns:
            return rest
        if re.fullmatch(r"\d+(?:\.\d+)?", unquoted):
            return ctx.map_asn(unquoted)
        return rest
    return _map_text(ctx, rest, category, remember=True)


def _map_f5_paths(ctx: SanitizeContext, line: str, object_category: str = "OBJ") -> str:
    def replace_path(match: re.Match[str]) -> str:
        partition = ctx.map_entity("PART", match.group(1))
        obj = ctx.map_entity(object_category, match.group(2))
        return f"/{partition}/{obj}"

    return _F5_PATH_RE.sub(replace_path, line)



_BLOCK_COMMENT_RE = re.compile(r"/\*(.*?)\*/", re.DOTALL)


def _redact_block_comments(ctx: SanitizeContext, text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        body = match.group(1).strip()
        if not body:
            return match.group(0)
        mapped = ctx.map_entity("DESC", body, remember=False)
        return f"/* {mapped} */"

    return _BLOCK_COMMENT_RE.sub(replace, text)


_FLAT_TOKEN_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'|[^\s;]+|;')
_FLAT_SECRET_QUALIFIERS = {
    "0", "5", "7", "8", "9", "ro", "rw", "read", "write",
    "readonly", "readwrite", "read-only", "read-write",
    "cipher", "simple", "irreversible-cipher", "encrypted", "md5", "sha",
}


def _redact_flat_secret_fields(ctx: SanitizeContext, line: str) -> str:
    matches = list(_FLAT_TOKEN_RE.finditer(line))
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
            if matches[next_index].group(0).lower() in _FLAT_SECRET_QUALIFIERS:
                next_index += 1
                continue
            break
        if next_index < len(matches) and next_index not in consumed:
            replacements[next_index] = _map_secret_token(ctx, matches[next_index].group(0))
            consumed.add(next_index)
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


class BraceConfigParser(BaseParser):
    """Parser for F5 TMSH, JunOS/VyOS brace configs, SR OS and PAN brace configs."""

    name = "brace"

    def _header_context(self, stack: list[str], line: str) -> str:
        return " ".join([*stack, line]).lower()

    def _map_f5_header(self, ctx: SanitizeContext, line: str, stack: list[str]) -> str:
        category = "USER" if "auth user" in self._header_context(stack, line) else "OBJ"
        before_brace = line.split("{", 1)[0]
        mapped_before = _map_f5_paths(ctx, before_brace, category)
        # Named F5 objects without an explicit /Partition/path prefix.
        mapped_before = re.sub(
            r"^(\s*(?:ltm\s+(?:virtual|pool|node|rule|snatpool)|net\s+(?:self|vlan|route)"
            r"|cm\s+device)\s+)(\S+)(\s*)$",
            lambda m: (
                m.group(1) + m.group(2) + m.group(3)
                if m.group(2).startswith("/")
                else m.group(1) + _map_token(ctx, m.group(2), "OBJ") + m.group(3)
            ),
            mapped_before,
        )
        mapped_before = re.sub(
            r"^(\s*auth\s+user\s+)(\S+)(\s*)$",
            lambda m: (
                m.group(1) + m.group(2) + m.group(3)
                if m.group(2).startswith("/")
                else m.group(1) + _map_token(ctx, m.group(2), "USER") + m.group(3)
            ),
            mapped_before,
        )
        if "{" in line:
            _, brace, after = line.partition("{")
            return mapped_before + brace + after
        return mapped_before

    def _map_brace_header(self, ctx: SanitizeContext, line: str, stack: list[str]) -> str:
        if "{" not in line:
            return line
        before, brace, after = line.partition("{")
        if "}" in before:
            return line
        mapped = before
        mapped = re.sub(
            r"(\bcommunity\s+)(\S+)",
            lambda m: m.group(1) + _map_secret_token(ctx, m.group(2)),
            mapped,
        )
        mapped = re.sub(
            r"(\bfrom-zone\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "ZONE"),
            mapped,
        )
        mapped = re.sub(
            r"(\bto-zone\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "ZONE"),
            mapped,
        )
        mapped = re.sub(
            r"(\bsecurity-zone\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "ZONE"),
            mapped,
        )
        mapped = re.sub(
            r"(\bzone\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "ZONE"),
            mapped,
        )
        mapped = re.sub(
            r"(\bpolicy\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
            mapped,
        )
        mapped = re.sub(
            r"(\b(?:address-set|address-group)\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
            mapped,
        )
        mapped = re.sub(
            r"(\buser\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "USER"),
            mapped,
        )
        mapped = re.sub(
            r"(\bbgp\s+)(\d+)",
            lambda m: m.group(1) + ctx.map_asn(m.group(2)),
            mapped,
        )
        mapped = re.sub(
            r"(\bvprn\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "VRF"),
            mapped,
        )
        mapped = re.sub(
            r"(\bvlan\s+)([A-Za-z0-9_.-]+)",
            lambda m: (
                m.group(1)
                + (_map_token(ctx, m.group(2), "VLAN") if ctx.config.redact_vlans else m.group(2))
            ),
            mapped,
        )
        mapped = re.sub(
            r"(\bethernet\s+)(\S+)",
            lambda m: m.group(1) + _map_iface_token(ctx, m.group(2)),
            mapped,
        )
        mapped = re.sub(
            r"(\bport\s+)(\S+)",
            lambda m: m.group(1) + _map_iface_token(ctx, m.group(2)),
            mapped,
        )
        mapped = re.sub(
            r"(\bgroup\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
            mapped,
        )
        mapped = re.sub(
            r"(\b(?:esp-group|ike-group)\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
            mapped,
        )
        mapped = re.sub(
            r"(\bsite-to-site\s+peer\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
            mapped,
        )
        mapped = re.sub(
            r"(\b(?:proposal|gateway|vpn|term|ike-gateway|tunnel-group)\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
            mapped,
        )
        mapped = re.sub(
            r"(\b(?:prefix-list|policy-statement)\s+)(\S+)",
            lambda m: m.group(1) + _map_token(ctx, m.group(2), "POL"),
            mapped,
        )

        stack_lower = [item.lower() for item in stack]
        if any("site-to-site" in item for item in stack_lower):
            mapped = re.sub(
                r"(\bpeer\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                mapped,
            )
        # JunOS address-book entries: "address web-server {".
        if any("address-book" in item for item in stack_lower):
            mapped = re.sub(
                r"(\baddress\s+)(\S+)",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ"),
                mapped,
            )
        # VyOS firewall policy: "firewall { name WAN_IN { ... } }".
        mapped = re.sub(
            r"(\bname\s+)(\S+)",
            lambda m: m.group(1)
            + (
                _map_token(ctx, m.group(2), "POL")
                if any("firewall" in item for item in stack_lower)
                else _map_token(ctx, m.group(2), "OBJ")
            ),
            mapped,
        )

        # Direct identifier headers in Palo Alto style nested blocks.
        stripped = mapped.strip()
        if _SIMPLE_TOKEN_RE.match(stripped):
            token_inner = stripped.strip("\"'")
            if token_inner.lower() not in _NON_BLOCK_KEYWORDS and stack_lower:
                top = stack_lower[-1]
                category = ""
                if top in {"address", "address-group"} or top.endswith("address-book"):
                    category = "OBJ"
                elif top == "service":
                    category = "SVC"
                elif top == "vlans":
                    category = "VLAN"
                elif top == "zone" or top == "zones":
                    category = "ZONE"
                elif top == "rules" or top.endswith("rules"):
                    category = "POL"
                elif top in {"interfaces", "interface"} or top.endswith("interfaces"):
                    category = "IFACE"
                if category == "IFACE":
                    mapped = mapped.replace(
                        stripped, _map_iface_token(ctx, stripped), 1
                    )
                elif category:
                    mapped = mapped.replace(stripped, _map_token(ctx, stripped, category), 1)
        return mapped + brace + after

    def _process_f5_statement(
        self,
        ctx: SanitizeContext,
        line: str,
        stack: list[str],
        schema: VendorSchema,
    ) -> str:
        context = " ".join(stack).lower()
        in_irule = "ltm rule" in context
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or in_irule:
            return line
        match = re.match(r"^(\s*)([A-Za-z0-9_-]+)(?:\s+(.*))?$", line)
        if not match:
            return line
        indent, key, rest = match.group(1), match.group(2), match.group(3) or ""
        lower = key.lower()
        new_rest = rest
        leading_secret = (
            None
            if is_secret_field_name(lower)
            else _redact_leading_rest_secret(ctx, rest)
        )
        if leading_secret is not None:
            new_rest = leading_secret
        elif lower in {"hostname", "host-name"}:
            new_rest = _map_text(ctx, rest, "HOST", remember=True)
        elif lower in {"domain", "domain-name"}:
            new_rest = _map_text(ctx, rest, "FQDN", remember=True)
        elif lower == "description" or lower == "comment":
            if ctx.config.redact_comments:
                new_rest = _map_text(ctx, rest, "DESC")
        elif lower == "community":
            if rest.strip().startswith("/"):
                new_rest = rest
            else:
                new_rest = _map_secret_rest(ctx, rest)
        elif is_secret_field_name(lower):
            new_rest = _map_secret_rest(ctx, rest)
        elif lower == "name":
            if "auth user" in context:
                category = "USER"
            elif "net vlan" in context:
                category = "VLAN"
            elif "firewall policy" in context:
                category = "POL"
            else:
                category = "OBJ"
            new_rest = _map_text(ctx, rest, category, remember=True)
        elif lower == "vlan":
            if not rest.strip().startswith("/") and ctx.config.redact_vlans:
                new_rest = _map_text(ctx, rest, "VLAN", remember=True)
        else:
            category = schema.identifier_category(lower)
            if (
                category is not None
                and "{" not in rest
                and "}" not in rest
            ):
                new_rest = _map_schema_statement_value(ctx, rest, category)
        if rest:
            return f"{indent}{key} {new_rest}"
        return f"{indent}{key}"

    def _process_nokia_flat(self, ctx: SanitizeContext, line: str) -> str:
        flat_match = re.match(
            r"^(\s*)([A-Za-z0-9_.:-]+)(\s+)(.*)$", line
        )
        if flat_match and not is_secret_field_name(flat_match.group(2)):
            leading_secret = _redact_leading_rest_secret(
                ctx, flat_match.group(4)
            )
            if leading_secret is not None:
                return (
                    flat_match.group(1)
                    + flat_match.group(2)
                    + flat_match.group(3)
                    + leading_secret
                )
        token_pattern = r'("[^"]*"|\'[^\']*\'|[^\s;]+)'

        def replace_value(pattern: str, category: str) -> None:
            nonlocal line

            def callback(match: re.Match[str]) -> str:
                return match.group(1) + _map_token(ctx, match.group(2), category)

            line = re.sub(pattern, callback, line, flags=re.IGNORECASE)

        replace_value(
            r"((?<![A-Za-z0-9_-])(?:system\s+name|hostname|host-name)\s+)("
            + token_pattern
            + ")",
            "HOST",
        )
        replace_value(
            r"((?<![A-Za-z0-9_-])(?:domain-name|domain)\s+)(" + token_pattern + ")",
            "FQDN",
        )
        # Configured interface names use map_interface semantics.
        line = re.sub(
            r"(\bport\s+)(" + token_pattern + ")",
            lambda m: m.group(1)
            + (
                f'"{ctx.map_interface(m.group(2)[1:-1])}"'
                if m.group(2).startswith('"')
                else ctx.map_interface(m.group(2))
            ),
            line,
            flags=re.IGNORECASE,
        )
        line = re.sub(
            r"(\brouter\s+interface\s+)(" + token_pattern + ")",
            lambda m: m.group(1)
            + (
                f'"{ctx.map_interface(m.group(2)[1:-1])}"'
                if m.group(2).startswith('"')
                else ctx.map_interface(m.group(2))
            ),
            line,
            flags=re.IGNORECASE,
        )
        replace_value(
            r"((?<![A-Za-z0-9_-])description\s+)(" + token_pattern + ")", "DESC"
        )
        replace_value(r"((?<![A-Za-z0-9_-])vprn\s+)(" + token_pattern + ")", "VRF")
        if re.search(r"\b(?:vprn|service|router)\b", line, flags=re.IGNORECASE):
            replace_value(
                r"((?<![A-Za-z0-9_-])name\s+)(" + token_pattern + ")", "VRF"
            )
        else:
            replace_value(
                r"((?<![A-Za-z0-9_-])name\s+)(" + token_pattern + ")", "HOST"
            )

        line = re.sub(
            r"(\b(?:autonomous-system|peer-as|local-as|as-number)\s+)(\S+)",
            lambda m: (
                m.group(1) + ctx.map_asn(m.group(2))
                if re.fullmatch(r"\d+(?:\.\d+)?", m.group(2))
                else m.group(0)
            ),
            line,
            flags=re.IGNORECASE,
        )
        line = re.sub(
            r"(\bbgp\s+)(\d+)\b",
            lambda m: m.group(1) + ctx.map_asn(m.group(2)),
            line,
            flags=re.IGNORECASE,
        )
        line = _redact_flat_secret_fields(ctx, line)
        return line

    def _process_brace_statement(
        self,
        ctx: SanitizeContext,
        line: str,
        stack: list[str],
        schema: VendorSchema,
    ) -> str:
        if "{" in line or "}" in line:
            return line
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            return line
        indent = line[: len(line) - len(line.lstrip())]
        trailing_semi = ""
        content = stripped
        if content.endswith(";"):
            trailing_semi = ";"
            content = content[:-1].rstrip()
        match = re.match(r"^([A-Za-z0-9_.:-]+)(?:\s+(.*))?$", content)
        if not match:
            return line
        key, rest = match.group(1), match.group(2) or ""
        lower = key.lower()
        new_rest = rest
        context = " ".join(stack).lower()
        leading_secret = (
            None
            if is_secret_field_name(lower)
            else _redact_leading_rest_secret(ctx, rest)
        )

        if leading_secret is not None:
            new_rest = leading_secret
        elif lower in {"host-name", "hostname"}:
            new_rest = _map_text(ctx, rest, "HOST", remember=True)
        elif lower in {"domain-name", "domain"}:
            new_rest = _map_text(ctx, rest, "FQDN", remember=True)
        elif lower in {"description", "comment"}:
            if ctx.config.redact_comments:
                new_rest = _map_text(ctx, rest, "DESC")
        elif lower in {"message", "banner"}:
            if ctx.config.redact_banners:
                new_rest = _map_text(ctx, rest, "BANNER")
        elif lower == "community":
            stripped_rest = rest.strip()
            if "snmp" in context:
                new_rest = _map_secret_rest(ctx, rest)
            elif re.match(r"(?i)^(?:add|remove|delete|replace)\s+", stripped_rest):
                new_rest = re.sub(
                    r"^(\s*\S+\s+)(\S+)(.*)$",
                    lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ") + m.group(3),
                    rest,
                    count=1,
                )
            else:
                new_rest = re.sub(
                    r"^(\s*)(\S+)(.*)$",
                    lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ") + m.group(3),
                    rest,
                    count=1,
                )
        elif lower in {"address", "address-set", "address-group"} and (
            "address-book" in context or "address-set" in context
        ):
            new_rest = re.sub(
                r"^(\s*)(\S+)(.*)$",
                lambda m: m.group(1) + _map_token(ctx, m.group(2), "OBJ") + m.group(3),
                rest,
                count=1,
            )
        elif lower == "proposal":
            new_rest = _map_token_list(ctx, rest, "OBJ", keep_keywords=True)
        elif is_secret_field_name(lower):
            new_rest = _map_secret_rest(ctx, rest)
        elif lower == "name":
            if "vlan" in context:
                new_rest = _map_text(ctx, rest, "VLAN", remember=True)
            elif any(item in context for item in ("vprn", "service", "router")):
                new_rest = _map_text(ctx, rest, "VRF", remember=True)
            elif "system" in context:
                new_rest = _map_text(ctx, rest, "HOST", remember=True)
            else:
                new_rest = _map_text(ctx, rest, "OBJ", remember=True)
        elif lower in {"source-address", "destination-address"}:
            new_rest = _map_token_list(ctx, rest, "OBJ", keep_keywords=True)
        elif lower in {"source", "destination"}:
            new_rest = _map_token_list(ctx, rest, "OBJ", keep_keywords=True)
        elif lower == "members" and "vlan" in context:
            new_rest = _map_token_list(ctx, rest, "VLAN", keep_keywords=True)
        elif lower in {"from", "to", "from-zone", "to-zone", "source-zone", "destination-zone"}:
            new_rest = _map_token_list(ctx, rest, "ZONE")
        elif lower in {"application", "service"}:
            new_rest = _map_token_list(ctx, rest, "SVC")
        elif lower == "user":
            new_rest = _map_token_list(ctx, rest, "USER")
        elif lower in {"autonomous-system", "peer-as", "remote-as", "local-as", "as-number"}:
            if re.fullmatch(r"\d+(?:\.\d+)?", rest.strip()):
                new_rest = ctx.map_asn(rest.strip())
        elif lower in {"vlan", "vlan-id"}:
            if ctx.config.redact_vlans or (
                lower == "vlan-id" and ctx.config.redact_vlan_ids
            ):
                new_rest = _map_text(ctx, rest, "VLAN", remember=True)
        elif lower in {"interface"}:
            if ctx.config.redact_interface_names:
                new_rest = _map_text(ctx, rest, "IFACE", remember=True)
        elif lower in {"port"}:
            if ctx.config.redact_interface_names:
                new_rest = _map_text(ctx, rest, "IFACE", remember=True)
        elif lower == "neighbor":
            new_rest = rest
        else:
            category = schema.identifier_category(lower)
            if category is not None:
                new_rest = _map_schema_statement_value(ctx, rest, category)

        if lower in {"md5", "sha", "sha1", "sha256", "sha384", "sha512"} and re.search(
            r"(?i)\bkey\s+", new_rest
        ):
            new_rest = re.sub(
                r"(?i)(\bkey\s+)(\"[^\"]*\"|'[^']*'|\S+)",
                lambda m: m.group(1) + _map_secret_token(ctx, m.group(2)),
                new_rest,
            )

        if rest:
            return f"{indent}{key} {new_rest}{trailing_semi}"
        return f"{indent}{key}{trailing_semi}"

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        if not any(ch in text for ch in "{}") and re.search(
            r"(?m)^\s*set\s+", text
        ):
            from confcloak.parsers.set_cli import SetCliParser

            return SetCliParser().sanitize(text, ctx)

        text = ctx.scrub_pem_blocks(text)
        if ctx.config.redact_comments:
            text = _redact_block_comments(ctx, text)
        is_f5 = bool(_F5_MARKER_RE.search(text))
        schema = load_vendor_schema("f5" if is_f5 else "juniper")
        lines = text.splitlines()
        output: list[str] = []
        stack: list[str] = []

        for raw in lines:
            line = raw
            stripped = raw.strip()
            stack_context = " ".join(stack).lower()
            in_irule = "ltm rule" in stack_context

            if stripped and not stripped.startswith("#") and not stripped.startswith("//"):
                if is_f5:
                    if not in_irule and "{" in line:
                        line = self._map_f5_header(ctx, line, stack)
                    line = _map_f5_paths(
                        ctx,
                        line,
                        "USER" if "auth user" in self._header_context(stack, line) else "OBJ",
                    )
                    if not in_irule:
                        line = self._process_f5_statement(ctx, line, stack, schema)
                else:
                    if "{" in line:
                        line = self._map_brace_header(ctx, line, stack)
                    else:
                        if ";" not in line:
                            line = self._process_nokia_flat(ctx, line)
                        line = self._process_brace_statement(ctx, line, stack, schema)
                line = ctx.scrub_quoted_strings(line)
                line = ctx.replace_known_symbols(line)
                line = ctx.scrub_inline_tokens(line)
            else:
                comment_match = re.match(r"^(\s*)(#+|//)([ \t]*)(.*?)\s*$", raw)
                if (
                    comment_match
                    and comment_match.group(4)
                    and ctx.config.redact_comments
                ):
                    line = (
                        comment_match.group(1)
                        + comment_match.group(2)
                        + comment_match.group(3)
                        + ctx.map_entity(
                            "DESC", comment_match.group(4), remember=False
                        )
                    )
                else:
                    line = ctx.scrub_inline_tokens(line)

            output.append(line)

            if "{" in raw or "}" in raw:
                header = raw.split("{", 1)[0].strip()
                for ch in raw:
                    if ch == "{":
                        stack.append(header)
                    elif ch == "}" and stack:
                        stack.pop()

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
