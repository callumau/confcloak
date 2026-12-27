"""Flat set-style, clish, EXOS, and MikroTik RouterOS parser."""

from __future__ import annotations

import re

from confcloak.parsers.base import BaseParser, SanitizeContext
from confcloak.schemas import VendorSchema, load_vendor_schema
from confcloak.secrets import PLACEHOLDER_RE, is_secret_field_name

_TOKEN_RE = re.compile(r'"[^"]*"|\'[^\']*\'|\[|\]|\S+')
_MIKROTIK_KV_RE = re.compile(
    r'(?P<key>[A-Za-z0-9_-]+)='
    r'(?P<val>"[^"]*"|\'[^\']*\'|.*?)(?=\s+[A-Za-z0-9_-]+=|$)'
)

_PALO_ROOTS = {
    "deviceconfig",
    "rulebase",
    "address",
    "address-group",
    "service",
    "service-group",
    "zone",
    "network",
    "vsys",
    "profiles",
    "shared",
    "log-settings",
    "application",
    "application-group",
    "tag",
}
_GAIA_ROOTS = {"hostname", "domainname", "snmp", "user", "bgp", "comment", "access-rule"}
_CLI_STOP_WORDS = {
    "from",
    "to",
    "source",
    "destination",
    "service",
    "application",
    "description",
    "action",
    "disabled",
    "tag",
    "log-setting",
    "profile-setting",
    "group",
    "negate-source",
    "negate-destination",
    "schedule",
    "rule-type",
    "uuid",
    "name",
    "match",
    "then",
    "source-address",
    "destination-address",
    "host-name",
    "domain-name",
    "encrypted-password",
    "password-hash",
    "pre-shared-key",
    "shared-secret",
    "community",
    "autonomous-system",
    "peer-as",
    "local-as",
    "as-number",
    "address",
    "address-set",
    "address-group",
    "policy",
    "security-zone",
    "from-zone",
    "to-zone",
    "user",
    "location",
    "contact",
    "mtu",
    "unit",
    "static",
    "dynamic",
    "filter",
}

_CLI_SECRET_QUALIFIERS = {
    "0",
    "5",
    "7",
    "8",
    "9",
    "key",
    "ascii-text",
    "hex",
    "cipher",
    "encrypted",
    "simple",
    "irreversible-cipher",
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


def _map_secret_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_secret(token[1:-1])}{quote}"
    return ctx.map_secret(token)


def _map_interface_token(ctx: SanitizeContext, token: str) -> str:
    if not token:
        return token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        quote = token[0]
        return f"{quote}{ctx.map_interface(token[1:-1])}{quote}"
    return ctx.map_interface(token)


def _next_index(tokens: list[str], start: int) -> int | None:
    index = start
    while index < len(tokens) and tokens[index] in {"[", "]"}:
        index += 1
    return index if index < len(tokens) else None


def _map_following(
    ctx: SanitizeContext,
    tokens: list[str],
    mapped: list[str],
    start: int,
    category: str,
    *,
    keep_keywords: bool = False,
    stop_words: set[str] | None = None,
    single: bool = False,
) -> None:
    stop = stop_words or _CLI_STOP_WORDS
    index = start
    while index < len(tokens):
        token = tokens[index]
        if token in {"[", "]"}:
            index += 1
            if single:
                continue
            continue
        if token.lower() in stop:
            break
        quoted = (
            len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}
        )
        inner = token[1:-1] if quoted else token
        if keep_keywords and inner.lower() in {"any", "all", "none"}:
            pass
        else:
            mapped[index] = _map_token(ctx, token, category)
        if single:
            break
        index += 1


def _map_rest(
    ctx: SanitizeContext,
    tokens: list[str],
    mapped: list[str],
    start: int,
    category: str,
    *,
    desc: bool = True,
) -> None:
    rest = tokens[start:]
    if not rest:
        return
    if len(rest) == 1:
        token = rest[0]
        if desc:
            mapped[start] = _map_token(ctx, token, category, remember=False)
        else:
            mapped[start] = _map_token(ctx, token, category)
        return
    joined = " ".join(rest)
    mapped[start] = _map_token(ctx, joined, category, remember=False)
    for index in range(start + 1, len(tokens)):
        mapped[index] = ""


def _apply_secret_or_desc_keys(
    ctx: SanitizeContext,
    tokens: list[str],
    mapped: list[str],
    *,
    host_keys: set[str] | None = None,
    domain_keys: set[str] | None = None,
) -> None:
    host_keys = host_keys or {"hostname", "host-name", "host", "sysname"}
    domain_keys = domain_keys or {"domain", "domain-name", "domainname"}
    index = 0
    while index < len(tokens):
        token = tokens[index]
        lower = token.lower()
        if lower in host_keys:
            nxt = _next_index(tokens, index + 1)
            if nxt is not None:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "HOST")
                index = nxt
        elif lower in domain_keys:
            nxt = _next_index(tokens, index + 1)
            if nxt is not None:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "FQDN")
                index = nxt
        elif lower in {"user", "users", "username"}:
            nxt = _next_index(tokens, index + 1)
            if nxt is not None:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "USER")
                index = nxt
        elif lower in {"description", "comment", "alias"}:
            nxt = _next_index(tokens, index + 1)
            if nxt is not None and ctx.config.redact_comments:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "DESC", remember=False)
                index = nxt
        elif (
            lower in {"banner", "message", "login-banner", "motd", "motd-and-banner"}
            or lower.endswith("-banner")
        ):
            nxt = _next_index(tokens, index + 1)
            while nxt is not None and tokens[nxt].strip("\"'").lower() in {
                "motd",
                "login-banner",
                "banner",
                "message",
            }:
                nxt = _next_index(tokens, nxt + 1)
            if nxt is not None and ctx.config.redact_banners:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "BANNER", remember=False)
                index = nxt
        elif lower == "community" and index > 0 and tokens[index - 1].lower() == "snmp-setting":
            nxt = _next_index(tokens, index + 1)
            if nxt is not None:
                mapped[nxt] = _map_token(ctx, tokens[nxt], "OBJ")
                index = nxt
        elif lower == "key":
            nxt = _next_index(tokens, index + 1)
            if nxt is not None and re.fullmatch(r"\d+", tokens[nxt].strip("\"'")):
                index = nxt
            elif nxt is not None:
                mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
                index = nxt
        elif is_secret_field_name(lower) or lower == "phash":
            nxt = _next_index(tokens, index + 1)
            while nxt is not None and tokens[nxt].strip("\"'").lower() in _CLI_SECRET_QUALIFIERS:
                nxt = _next_index(tokens, nxt + 1)
            if nxt is not None:
                mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
                index = nxt
        index += 1


def _map_schema_palo_token(
    ctx: SanitizeContext, token: str, category: str
) -> str:
    unquoted = token
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        unquoted = token[1:-1]
    if PLACEHOLDER_RE.fullmatch(unquoted):
        return token
    if category == "DESC":
        if not ctx.config.redact_comments:
            return token
        return _map_token(ctx, token, "DESC", remember=False)
    if category == "BANNER":
        if not ctx.config.redact_banners:
            return token
        return _map_token(ctx, token, "BANNER", remember=False)
    if category == "VLAN":
        if not ctx.config.redact_vlans:
            return token
        return _map_token(ctx, token, "VLAN", remember=False)
    if category == "IFACE":
        if not ctx.config.redact_interface_names:
            return token
        return _map_interface_token(ctx, token)
    if category == "ASN":
        if not ctx.config.redact_asns:
            return token
        if re.fullmatch(r"\d+(?:\.\d+)?", unquoted):
            quote = token[0] if unquoted != token else ""
            return f"{quote}{ctx.map_asn(unquoted)}{quote}"
        return token
    return _map_token(ctx, token, category, remember=False)


def _apply_palo_schema_identifiers(
    ctx: SanitizeContext,
    schema: VendorSchema,
    tokens: list[str],
    mapped: list[str],
) -> None:
    stop = _CLI_STOP_WORDS | {
        "from",
        "to",
        "source",
        "destination",
        "security",
        "rules",
        "rulebase",
        "address",
        "zone",
        "application",
    }
    consumed: set[int] = set()
    for index, token in enumerate(tokens):
        if index in consumed:
            continue
        if token in {"[", "]", "{", "}", ";", ","}:
            continue
        if len(token) >= 2 and token[0] in {'"', "'"} and token[-1] == token[0]:
            continue
        category = schema.identifier_category(token)
        if category is None:
            continue
        next_index = index + 1
        while next_index < len(tokens) and tokens[next_index] in {
            "[",
            "]",
            "{",
            "}",
            ";",
            ",",
        }:
            next_index += 1
        if next_index >= len(tokens):
            continue
        next_token = tokens[next_index]
        next_unquoted = next_token
        if (
            len(next_token) >= 2
            and next_token[0] == next_token[-1]
            and next_token[0] in {'"', "'"}
        ):
            next_unquoted = next_token[1:-1]
        if next_token != "[" and next_unquoted.lower() in stop:
            continue
        if next_token == "[":
            cursor = next_index + 1
            while cursor < len(tokens) and tokens[cursor] != "]":
                if cursor not in consumed:
                    if (
                        tokens[cursor].lower() not in stop
                        and mapped[cursor] == tokens[cursor]
                    ):
                        mapped[cursor] = _map_schema_palo_token(
                            ctx, tokens[cursor], category
                        )
                    consumed.add(cursor)
                cursor += 1
            consumed.add(next_index)
            if cursor < len(tokens):
                consumed.add(cursor)
        elif next_index not in consumed:
            if mapped[next_index] == tokens[next_index]:
                mapped[next_index] = _map_schema_palo_token(
                    ctx, next_token, category
                )
            consumed.add(next_index)


class SetCliParser(BaseParser):
    """Parser for Palo Alto set, JunOS set, Gaia, EXOS, and RouterOS CLI."""

    name = "set_cli"

    def _process_mikrotik_line(self, ctx: SanitizeContext, line: str) -> str:
        lower_line = line.lower()

        def replace_kv(match: re.Match[str]) -> str:
            key = match.group("key")
            value = match.group("val")
            lower_key = key.lower()
            quote = ""
            inner = value
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                quote = value[0]
                inner = value[1:-1]
            result = inner
            if is_secret_field_name(lower_key) or lower_key == "phash":
                return f'{key}="{ctx.map_secret(inner)}"'
            elif lower_key == "name":
                if "/system identity" in lower_line or " identity " in lower_line:
                    result = ctx.map_entity("HOST", inner)
                elif "/user " in lower_line or lower_line.lstrip().startswith("/user"):
                    result = ctx.map_entity("USER", inner)
                elif "/ppp secret" in lower_line:
                    result = ctx.map_entity("USER", inner)
                elif "/ip ipsec" in lower_line or "security-profiles" in lower_line:
                    result = ctx.map_entity("OBJ", inner)
                else:
                    result = ctx.map_entity("OBJ", inner)
            elif lower_key == "comment":
                if ctx.config.redact_comments:
                    result = ctx.map_entity("DESC", inner, remember=False)
            elif lower_key == "list":
                result = ctx.map_entity("OBJ", inner)
            elif lower_key == "ssid":
                result = ctx.map_entity("OBJ", inner)
            elif lower_key in {"as", "remote-as", "local-as"}:
                result = ctx.map_asn(inner)
            elif lower_key in {"interface", "in-interface", "out-interface"}:
                result = ctx.map_interface(inner)
            elif lower_key in {"src-address-list", "dst-address-list"}:
                result = ctx.map_entity("OBJ", inner)
            elif lower_key == "chain":
                if inner.lower() not in {
                    "input",
                    "output",
                    "forward",
                    "srcnat",
                    "dstnat",
                    "prerouting",
                    "postrouting",
                    "mangle",
                }:
                    result = ctx.map_entity("OBJ", inner)
            elif lower_key == "jump-target":
                result = ctx.map_entity("OBJ", inner)
            elif lower_key == "domain":
                result = ctx.map_entity("FQDN", inner)
            return f"{key}={quote}{result}{quote}"

        return _MIKROTIK_KV_RE.sub(replace_kv, line)

    def _process_palo_set(self, ctx: SanitizeContext, tokens: list[str]) -> list[str]:
        mapped = list(tokens)
        schema = load_vendor_schema("paloalto")
        _apply_secret_or_desc_keys(ctx, tokens, mapped)
        if len(tokens) >= 3 and tokens[0].lower() == "set":
            root = tokens[1].lower()
            if root in {"address", "address-group"}:
                mapped[2] = _map_token(ctx, tokens[2], "OBJ")
                if len(tokens) > 3:
                    for index in range(3, len(tokens)):
                        if tokens[index].lower() in {"static", "dynamic", "filter"}:
                            _map_following(
                                ctx,
                                tokens,
                                mapped,
                                index + 1,
                                "OBJ",
                                keep_keywords=True,
                            )
                            break
            elif root == "network":
                if len(tokens) >= 4 and tokens[2].lower() in {
                    "object",
                    "host",
                    "group",
                    "address",
                }:
                    mapped[3] = _map_token(ctx, tokens[3], "OBJ")
                elif len(tokens) >= 4 and tokens[2].lower() == "service":
                    mapped[3] = _map_token(ctx, tokens[3], "SVC")
                for idx, token in enumerate(tokens):
                    lower_token = token.lower()
                    if lower_token == "virtual-router" and idx + 1 < len(tokens):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "VRF")
                    if (
                        lower_token == "ike"
                        and idx + 2 < len(tokens)
                        and tokens[idx + 1].lower() == "gateway"
                    ):
                        mapped[idx + 2] = _map_token(ctx, tokens[idx + 2], "OBJ")
                    if (
                        lower_token in {"crypto-profiles", "tunnels", "proposal"}
                        and idx + 1 < len(tokens)
                    ):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
                    if lower_token in {"local-as", "peer-as", "as-number", "autonomous-system"}:
                        nxt = _next_index(tokens, idx + 1)
                        if nxt is not None and re.fullmatch(
                            r"\d+(?:\.\d+)?", tokens[nxt].strip("\"'")
                        ):
                            mapped[nxt] = ctx.map_asn(tokens[nxt].strip("\"'"))
                    if lower_token == "interface-management-profile" and idx + 1 < len(tokens):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
                    if lower_token == "peer-group" and idx + 1 < len(tokens):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
                    if lower_token == "peer" and idx + 1 < len(tokens):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
                    if (
                        lower_token in {"import", "export"}
                        and idx > 0
                        and tokens[idx - 1].lower() == "route-map"
                        and idx + 1 < len(tokens)
                    ):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
                for idx, token in enumerate(tokens):
                    inner_token = token.strip("\"'")
                    if re.fullmatch(
                        r"(?:ethernet\d+(?:/\d+)*|ae\d+|tunnel\.\d+"
                        r"|loopback\.\d+|vlan\.\d+)",
                        inner_token,
                        flags=re.IGNORECASE,
                    ):
                        mapped[idx] = _map_interface_token(ctx, token)
            elif root in {"service", "service-group"}:
                mapped[2] = _map_token(ctx, tokens[2], "SVC")
            elif root == "zone":
                mapped[2] = _map_token(ctx, tokens[2], "ZONE")
            elif root == "rulebase":
                for index in range(2, len(tokens)):
                    if tokens[index].lower() == "rules" and index + 1 < len(tokens):
                        rule_name_index = index + 1
                        mapped[rule_name_index] = _map_token(
                            ctx, tokens[rule_name_index], "POL"
                        )
                        pos = rule_name_index + 1
                        while pos < len(tokens):
                            lower = tokens[pos].lower()
                            if lower in {"from", "to"}:
                                _map_following(ctx, tokens, mapped, pos + 1, "ZONE")
                            elif lower in {"source", "destination"}:
                                _map_following(
                                    ctx,
                                    tokens,
                                    mapped,
                                    pos + 1,
                                    "OBJ",
                                    keep_keywords=True,
                                )
                            elif lower in {"service", "application"}:
                                _map_following(
                                    ctx,
                                    tokens,
                                    mapped,
                                    pos + 1,
                                    "SVC",
                                    keep_keywords=True,
                                )
                            elif lower == "description":
                                nxt = _next_index(tokens, pos + 1)
                                if nxt is not None and ctx.config.redact_comments:
                                    mapped[nxt] = _map_token(
                                        ctx, tokens[nxt], "DESC", remember=False
                                    )
                            elif lower == "tag":
                                _map_following(
                                    ctx,
                                    tokens,
                                    mapped,
                                    pos + 1,
                                    "OBJ",
                                    keep_keywords=True,
                                )
                            pos += 1
                        break
            elif root == "deviceconfig":
                for idx, token in enumerate(tokens):
                    if token.lower() == "trap-server-manager" and idx + 1 < len(tokens):
                        mapped[idx + 1] = _map_token(ctx, tokens[idx + 1], "OBJ")
        _apply_palo_schema_identifiers(ctx, schema, tokens, mapped)
        return mapped

    def _process_juniper_set(self, ctx: SanitizeContext, tokens: list[str]) -> list[str]:
        mapped = list(tokens)
        _apply_secret_or_desc_keys(ctx, tokens, mapped)
        lower_tokens = [token.lower() for token in tokens]

        if len(tokens) >= 2 and lower_tokens[0] == "set":
            if lower_tokens[1] in {"interface", "interfaces"} and len(tokens) >= 3:
                mapped[2] = _map_interface_token(ctx, tokens[2])
            if lower_tokens[1] == "firewall":
                for index, lower in enumerate(lower_tokens):
                    if lower == "name" and index + 1 < len(tokens):
                        mapped[index + 1] = _map_token(ctx, tokens[index + 1], "POL")
            if lower_tokens[1] == "applications" and len(tokens) >= 3:
                if lower_tokens[2] == "application" and len(tokens) >= 4:
                    mapped[3] = _map_token(ctx, tokens[3], "SVC")

        for index, lower in enumerate(lower_tokens):
            if lower == "user" and index + 1 < len(tokens):
                if "login" in lower_tokens or "system" in lower_tokens:
                    mapped[index + 1] = _map_token(ctx, tokens[index + 1], "USER")
            elif lower in {"security-zone", "from-zone", "to-zone", "zone"}:
                if index + 1 < len(tokens):
                    mapped[index + 1] = _map_token(ctx, tokens[index + 1], "ZONE")
            elif lower in {"address-set", "address-group"} and index + 1 < len(tokens):
                mapped[index + 1] = _map_token(ctx, tokens[index + 1], "OBJ")
            elif lower == "address" and index + 1 < len(tokens):
                if index > 0 and lower_tokens[index - 1] in {"book", "global"} or (
                    "address-book" in lower_tokens
                ):
                    mapped[index + 1] = _map_token(ctx, tokens[index + 1], "OBJ")
            elif lower == "policy" and index + 1 < len(tokens):
                mapped[index + 1] = _map_token(ctx, tokens[index + 1], "POL")
            elif lower in {"source-address", "destination-address"} and index + 1 < len(tokens):
                _map_following(
                    ctx,
                    tokens,
                    mapped,
                    index + 1,
                    "OBJ",
                    keep_keywords=True,
                )
            elif lower == "application" and index + 1 < len(tokens):
                _map_following(
                    ctx,
                    tokens,
                    mapped,
                    index + 1,
                    "SVC",
                    keep_keywords=True,
                )
            elif lower in {"autonomous-system", "peer-as", "local-as", "as-number"}:
                nxt = _next_index(tokens, index + 1)
                if nxt is not None and re.fullmatch(r"\d+(?:\.\d+)?", tokens[nxt]):
                    mapped[nxt] = ctx.map_asn(tokens[nxt])
            elif lower in {"location", "contact"} and "snmp" in lower_tokens:
                if index + 1 < len(tokens):
                    _map_rest(ctx, tokens, mapped, index + 1, "DESC")
                    break

        if (
            len(tokens) >= 5
            and lower_tokens[1] == "protocols"
            and lower_tokens[2] == "bgp"
            and re.fullmatch(r"\d+(?:\.\d+)?", tokens[3])
        ):
            mapped[3] = ctx.map_asn(tokens[3])
        return mapped

    def _process_gaia_set(self, ctx: SanitizeContext, tokens: list[str]) -> list[str]:
        mapped = list(tokens)
        _apply_secret_or_desc_keys(ctx, tokens, mapped)
        lower_tokens = [token.lower() for token in tokens]
        is_add = lower_tokens[0] == "add" if lower_tokens else False

        if "access-rule" in lower_tokens:
            ar_idx = lower_tokens.index("access-rule")
            if "name" in lower_tokens[ar_idx + 1 :]:
                name_idx = lower_tokens.index("name", ar_idx + 1)
                nxt = _next_index(tokens, name_idx + 1)
                if nxt is not None:
                    mapped[nxt] = _map_token(ctx, tokens[nxt], "POL")
            else:
                nxt = _next_index(tokens, ar_idx + 1)
                if nxt is not None and lower_tokens[nxt] not in _CLI_STOP_WORDS:
                    mapped[nxt] = _map_token(ctx, tokens[nxt], "POL")
            for index, lower in enumerate(lower_tokens):
                if lower in {"source-address", "destination-address"}:
                    _map_following(
                        ctx, tokens, mapped, index + 1, "OBJ", keep_keywords=True
                    )
                elif lower == "service":
                    _map_following(ctx, tokens, mapped, index + 1, "SVC")

        if lower_tokens and lower_tokens[0] == "set":
            root = lower_tokens[1] if len(lower_tokens) > 1 else ""
            if root in {"hostname", "domainname"}:
                if len(tokens) >= 3:
                    category = "HOST" if root == "hostname" else "FQDN"
                    mapped[2] = _map_token(ctx, tokens[2], category)
            elif root == "user":
                if len(tokens) >= 3:
                    mapped[2] = _map_token(ctx, tokens[2], "USER")
            elif root == "snmp":
                if "community" in lower_tokens:
                    idx = lower_tokens.index("community")
                    nxt = _next_index(tokens, idx + 1)
                    if nxt is not None:
                        mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
                elif "contact" in lower_tokens or "location" in lower_tokens:
                    idx = (
                        lower_tokens.index("contact")
                        if "contact" in lower_tokens
                        else lower_tokens.index("location")
                    )
                    if ctx.config.redact_comments and idx + 1 < len(tokens):
                        _map_rest(ctx, tokens, mapped, idx + 1, "DESC")
            elif root == "bgp":
                for index, lower in enumerate(lower_tokens):
                    if lower in {"remote-as", "local-as", "as"}:
                        nxt = _next_index(tokens, index + 1)
                        if nxt is not None and re.fullmatch(
                            r"\d+(?:\.\d+)?", tokens[nxt]
                        ):
                            mapped[nxt] = ctx.map_asn(tokens[nxt])
            elif root == "comment":
                if len(tokens) >= 3 and ctx.config.redact_comments:
                    _map_rest(ctx, tokens, mapped, 2, "DESC")
        elif is_add:
            for index, lower in enumerate(lower_tokens):
                if lower in {"user", "username"} and index + 1 < len(tokens):
                    mapped[index + 1] = _map_token(ctx, tokens[index + 1], "USER")
        if lower_tokens and lower_tokens[0] == "comment":
            if len(tokens) >= 2 and ctx.config.redact_comments:
                _map_rest(ctx, tokens, mapped, 1, "DESC")
        if "password-hash" in lower_tokens:
            idx = lower_tokens.index("password-hash")
            nxt = _next_index(tokens, idx + 1)
            if nxt is not None:
                mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
        if "password" in lower_tokens:
            idx = lower_tokens.index("password")
            nxt = _next_index(tokens, idx + 1)
            if nxt is not None:
                mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
        return mapped

    def _process_extreme(self, ctx: SanitizeContext, tokens: list[str]) -> list[str]:
        mapped = list(tokens)
        lower_tokens = [token.lower() for token in tokens]
        first = lower_tokens[0] if lower_tokens else ""

        if first == "configure" and len(tokens) >= 3 and lower_tokens[1] == "snmp":
            if lower_tokens[2] in {"sysname", "system-name"} and len(tokens) >= 4:
                mapped[3] = _map_token(ctx, tokens[3], "HOST")
            elif lower_tokens[2] in {"syslocation", "syscontact"} and len(tokens) >= 4:
                if ctx.config.redact_comments:
                    _map_rest(ctx, tokens, mapped, 3, "DESC")
            elif "community" in lower_tokens:
                idx = lower_tokens.index("community")
                nxt = _next_index(tokens, idx + 1)
                if nxt is not None and lower_tokens[nxt] in {
                    "readonly",
                    "readwrite",
                    "read-only",
                    "read-write",
                }:
                    nxt = _next_index(tokens, nxt + 1)
                if nxt is not None:
                    mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
        if first == "configure" and len(tokens) >= 3 and lower_tokens[1] == "vlan":
            if ctx.config.redact_vlans:
                mapped[2] = _map_token(ctx, tokens[2], "VLAN")
            if "tag" in lower_tokens:
                idx = lower_tokens.index("tag")
                nxt = _next_index(tokens, idx + 1)
                if nxt is not None and ctx.config.redact_vlan_ids:
                    mapped[nxt] = _map_token(ctx, tokens[nxt], "VLAN")
        if first == "create" and len(tokens) >= 3 and lower_tokens[1] == "vlan":
            if ctx.config.redact_vlans:
                mapped[2] = _map_token(ctx, tokens[2], "VLAN")
        if first == "create" and "account" in lower_tokens:
            idx = lower_tokens.index("account")
            user_idx = idx + 1
            if user_idx < len(tokens) and tokens[user_idx].lower() in {
                "admin",
                "operator",
                "user",
                "read-only",
                "read-write",
            }:
                user_idx += 1
            if user_idx < len(tokens):
                mapped[user_idx] = _map_token(ctx, tokens[user_idx], "USER")
            for key in ("encrypted", "password"):
                if key in lower_tokens:
                    kidx = lower_tokens.index(key)
                    nxt = _next_index(tokens, kidx + 1)
                    if nxt is not None:
                        mapped[nxt] = _map_secret_token(ctx, tokens[nxt])
                    break
        if first == "configure" and len(tokens) >= 3 and lower_tokens[1] == "bgp":
            for index, lower in enumerate(lower_tokens):
                if lower in {"as-number", "as", "remote-as", "local-as"}:
                    nxt = _next_index(tokens, index + 1)
                    if nxt is not None and re.fullmatch(r"\d+(?:\.\d+)?", tokens[nxt]):
                        mapped[nxt] = ctx.map_asn(tokens[nxt])
        return mapped

    def _process_unified_set(self, ctx: SanitizeContext, tokens: list[str]) -> list[str]:
        lower_tokens = [token.lower() for token in tokens]
        if not lower_tokens:
            return tokens
        if lower_tokens[0] == "set" and len(tokens) > 1:
            root = lower_tokens[1]
            if root in _PALO_ROOTS:
                return self._process_palo_set(ctx, tokens)
            if root in _GAIA_ROOTS:
                return self._process_gaia_set(ctx, tokens)
            return self._process_juniper_set(ctx, tokens)
        if lower_tokens[0] in {"add", "comment"} or "password-hash" in lower_tokens:
            return self._process_gaia_set(ctx, tokens)
        if lower_tokens[0] in {"configure", "create", "delete"}:
            return self._process_extreme(ctx, tokens)
        mapped = list(tokens)
        _apply_secret_or_desc_keys(ctx, tokens, mapped)
        return mapped

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        text = ctx.scrub_pem_blocks(text)
        stripped = text.lstrip()
        if stripped.startswith("<"):
            from confcloak.parsers.generic import GenericParser

            return GenericParser().sanitize(text, ctx)
        if "{" in text and re.search(r"(?m)^\s*[^\n#]*\{\s*$", text):
            from confcloak.parsers.brace import BraceConfigParser

            return BraceConfigParser().sanitize(text, ctx)

        is_mikrotik = bool(re.search(r"(?m)^\s*/[a-z]", text)) or bool(
            re.search(r"\b(?:name|comment|password|secret|address|list|ssid)=", text)
        )
        output: list[str] = []
        for raw in text.splitlines():
            if not raw.strip():
                output.append(ctx.scrub_inline_tokens(raw))
                continue
            stripped_raw = raw.lstrip()
            if stripped_raw.startswith(("#", "//")):
                comment_match = re.match(r"^(\s*)(#+|//)([ \t]*)(.*?)\s*$", raw)
                if (
                    comment_match
                    and comment_match.group(4)
                    and ctx.config.redact_comments
                ):
                    output.append(
                        comment_match.group(1)
                        + comment_match.group(2)
                        + comment_match.group(3)
                        + ctx.map_entity(
                            "DESC", comment_match.group(4), remember=False
                        )
                    )
                else:
                    output.append(ctx.scrub_inline_tokens(raw))
                continue
            if is_mikrotik and (
                raw.lstrip().startswith("/")
                or "=" in raw
            ):
                line = self._process_mikrotik_line(ctx, raw)
            else:
                indent = raw[: len(raw) - len(raw.lstrip())]
                tokens = _TOKEN_RE.findall(raw.strip())
                mapped = self._process_unified_set(ctx, tokens)
                line = indent + " ".join(token for token in mapped if token != "")
            line = ctx.scrub_quoted_strings(line)
            line = ctx.replace_known_symbols(line)
            line = ctx.scrub_inline_tokens(line)
            output.append(line)

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
