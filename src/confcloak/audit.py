"""Independent, fail-closed leak audit gate for confcloak."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from typing import Literal

from confcloak.config import CloakConfig
from confcloak.ip_mapper import (
    is_special_ipv4,
    is_special_ipv6,
    is_subnet_mask,
    is_wildcard_mask,
)
from confcloak.secrets import (
    FQDN_RE,
    INTERFACE_TOKEN_RE,
    PLACEHOLDER_RE,
    SECRET_KEYWORDS,
    is_fqdn_like,
    is_high_entropy_secret,
    is_secret_field_name,
    shannon_entropy,
)

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

SAFE_VENDOR_KEYWORDS: frozenset[str] = frozenset(
    {
        "accept",
        "deny",
        "permit",
        "drop",
        "enable",
        "disable",
        "all",
        "any",
        "ALL",
        "HTTP",
        "HTTPS",
        "SSH",
        "DNS",
        "PING",
        "NTP",
        "SNMP",
        "ICMP",
        "TCP",
        "UDP",
        "tcp",
        "udp",
        "ip",
        "both",
        "in",
        "out",
        "up",
        "down",
        "active",
        "passive",
        "static",
        "dhcp",
        "auto",
        "full",
        "half",
        "none",
        "default",
        "trust",
        "untrust",
        "inbound",
        "outbound",
        "reject",
        "log",
        "syslog",
        "local",
        "remote",
        "aes256",
        "sha256",
        "sha384",
        "sha512",
        "dh14",
        "dh19",
        "dh20",
        "dh21",
        "high",
        "medium",
        "low",
        "critical",
        "warning",
        "info",
        "normal",
        "always",
        "never",
        "true",
        "false",
        "yes",
        "no",
    }
)
_SAFE_LOWER = frozenset(word.lower() for word in SAFE_VENDOR_KEYWORDS)

_V4_RE = re.compile(
    r"(?<![A-Za-z0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![A-Za-z0-9]|\.\d)"
)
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
_V6_RE = re.compile(
    rf"(?<![0-9A-Fa-f:])((?:{_V6_ADDR_PATTERN}))(?![0-9A-Fa-f:])"
)
_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")

_GENERIC_SECRET_KEYWORDS = SECRET_KEYWORDS - {"message-digest-key", "key-string"}
_SECRET_KW_ALT = "|".join(
    sorted(
        (re.escape(keyword) for keyword in _GENERIC_SECRET_KEYWORDS),
        key=len,
        reverse=True,
    )
)
_VALUE_TOKEN = r'(?:"[^"\n]*"|\'[^\'\n]*\'|\S+)'
_SECRET_KEY_QUALIFIER_RE = r"(?:(?:0|5|7|8|9|md5|sha\S*)\s+)*"
_SNMP_USER_AUTH_RE = re.compile(
    rf"(?i)\bsnmp-server\s+user\b[^\n]*?\bauth\s+\S+\s+({_VALUE_TOKEN})"
)
_SNMP_USER_PRIV_RE = re.compile(
    rf"(?i)\bsnmp-server\s+user\b[^\n]*?\bpriv\s+\S+(?:\s+\d+)?\s+({_VALUE_TOKEN})"
)
_MESSAGE_DIGEST_KEY_RE = re.compile(
    rf"(?i)\bmessage-digest-key\s+\d+\s+(?:md5|sha\S*)\s+"
    rf"{_SECRET_KEY_QUALIFIER_RE}({_VALUE_TOKEN})"
)
_STANDBY_AUTH_RE = re.compile(
    rf"(?i)\bstandby\s+\S+\s+authentication\s+(?:md5\s+)?"
    rf"(?:key-string\s+)?{_SECRET_KEY_QUALIFIER_RE}({_VALUE_TOKEN})"
)
_KEY_STRING_RE = re.compile(
    rf"(?i)\bkey-string\s+{_SECRET_KEY_QUALIFIER_RE}({_VALUE_TOKEN})"
)
_NTP_AUTH_KEY_RE = re.compile(
    r"(?i)^\s*ntp\s+authentication-key\s+\d+\s+\S+(?:\s+(.*))?$"
)
_DEDICATED_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    _SNMP_USER_AUTH_RE,
    _SNMP_USER_PRIV_RE,
    _MESSAGE_DIGEST_KEY_RE,
    _STANDBY_AUTH_RE,
    _KEY_STRING_RE,
)
_SECRET_QUALIFIERS = (
    r"(?:0|5|7|8|9|simple|cipher|irreversible-cipher|encrypted|md5|sha\S*"
    r"|ro|rw|read|write|readonly|readwrite|read-only|read-write|ENC"
    r"|key|ascii-text|hex)"
)
_SECRET_LINE_RE = re.compile(
    rf"(?i)(?<![A-Za-z0-9_-])(?:{_SECRET_KW_ALT})[\s:=]+"
    rf"(?:{_SECRET_QUALIFIERS}[\s]+)*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s,;]+)"
)
_BENIGN_HEADER_RE = re.compile(r"(?i)^\s*config\s+system\s+snmp\s+community\s*$")
_SAFE_SECRET_VALUES = frozenset({"enable", "disable", "none", "{", "}"})
_REDACTED_SECRET_RE = re.compile(r"^[\"']?REDACTED_SECRET_\d{4}[\"']?$")

_MAC_COLON_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
_MAC_DOT_RE = re.compile(r"\b(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_.\-:@]+")
_QUOTED_RE = re.compile(
    r'"((?:[^"\\\n]|\\.)*)"|(?<!\w)\'((?:[^\'\\\n]|\\.)*)\'(?!\w)'
)
_URL_CREDENTIAL_RE = re.compile(
    r"\b[A-Za-z][A-Za-z0-9+.-]*://(?!REDACTED_SECRET_\d{4}@)[^/\s@]+@"
)
_AUTH_HEADER_VIOLATION_RE = re.compile(
    r"(?i)\bAuthorization:\s*(?:Basic|Bearer)\s+"
    r"(?!REDACTED_SECRET_\d{4}\b)\S+"
)
_XML_SECRET_RE = re.compile(r"<([A-Za-z0-9_:-]+)>([^<]+)</\1>")
_XML_TAG_RE = re.compile(r"<(?:\"[^\"]*\"|'[^']*'|[^>\"'])*>")
_XML_METADATA_RE = re.compile(r"(?i)<!--|<!DOCTYPE|<!ENTITY|<\?")
_XML_CDATA_LINE_RE = re.compile(r"<!\[CDATA\[(.*?)(?:\]\]>|$)")
_XML_ATTR_RE = re.compile(
    r'([A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*("[^"]*"|\'[^\']*\')'
)
_XML_SECRET_TAG_NAMES = frozenset(
    {"pwd", "passwd", "pass", "credential", "cred", "apikey", "token", "secret", "psk"}
)
_URL_USERINFO_SNIPPET_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://)[^/\s@]+@"
)
_AUTH_SNIPPET_RE = re.compile(
    r"(?i)(\bAuthorization\s*:\s*(?:Basic|Bearer)\s+)\S+"
)
_REDACTED_SECRET_SEARCH_RE = re.compile(
    r'(?:"REDACTED_SECRET_\d{4}"|\'REDACTED_SECRET_\d{4}\'|REDACTED_SECRET_\d{4})'
)

_DEFAULT_SYNTHETIC_V4 = ipaddress.IPv4Network("198.18.0.0/15")
_DEFAULT_SYNTHETIC_V6 = ipaddress.IPv6Network("2001:db8::/32")


@dataclass
class AuditFinding:
    file: str
    line: int
    severity: Severity
    category: str
    snippet: str
    message: str


@dataclass
class AuditReport:
    files_checked: int
    findings: list[AuditFinding] = field(default_factory=list)
    passed: bool = True

    def to_dict(self) -> dict:
        return {
            "files_checked": self.files_checked,
            "findings": [asdict(finding) for finding in self.findings],
            "passed": self.passed,
        }


def _parse_allowed_cidrs(
    cidrs: set[str] | None, version: int
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs or ():
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if network.version == version:
            networks.append(network)
    return networks


def _is_exempt_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowed_ips: set[str] | None,
    allowed_cidrs: set[str] | None,
    *,
    line: str = "",
    end_offset: int = 0,
) -> bool:
    if isinstance(ip, ipaddress.IPv4Address):
        if is_special_ipv4(ip):
            return True
        if allowed_ips is None:
            return ip in _DEFAULT_SYNTHETIC_V4
    else:
        if is_special_ipv6(ip):
            return True
        if allowed_ips is None:
            return ip in _DEFAULT_SYNTHETIC_V6

    if allowed_ips is None:
        return False
    if str(ip) in allowed_ips:
        return True

    if allowed_cidrs:
        suffix = line[end_offset:]
        if suffix.startswith("/"):
            match = re.match(r"/(\d{1,3})(?!\d)", suffix)
            if match is not None:
                candidate_cidr = f"{ip}/{match.group(1)}"
                if candidate_cidr in allowed_cidrs:
                    return True
                try:
                    network = ipaddress.ip_network(candidate_cidr, strict=False)
                except ValueError:
                    network = None
                if network is not None:
                    for raw in allowed_cidrs:
                        try:
                            allowed = ipaddress.ip_network(raw, strict=False)
                        except ValueError:
                            continue
                        if allowed == network:
                            return True
        for network in _parse_allowed_cidrs(allowed_cidrs, ip.version):
            if ip in network:
                return True
    return False


def _is_placeholder_or_allowed_ip(
    value: str,
    allowed_ips: set[str] | None,
    allowed_cidrs: set[str] | None,
) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if PLACEHOLDER_RE.fullmatch(stripped):
        return True
    try:
        if "/" in stripped:
            if allowed_ips is None:
                net = ipaddress.ip_network(stripped, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    return is_special_ipv4(net.network_address) or net.subnet_of(
                        _DEFAULT_SYNTHETIC_V4
                    )
                return is_special_ipv6(net.network_address) or net.subnet_of(
                    _DEFAULT_SYNTHETIC_V6
                )
            for raw in allowed_cidrs or ():
                try:
                    if ipaddress.ip_network(raw, strict=False) == ipaddress.ip_network(
                        stripped, strict=False
                    ):
                        return True
                except ValueError:
                    continue
            net = ipaddress.ip_network(stripped, strict=False)
            return _is_exempt_ip(net.network_address, allowed_ips, allowed_cidrs)
        ip = ipaddress.ip_address(stripped)
        return _is_exempt_ip(ip, allowed_ips, allowed_cidrs)
    except ValueError:
        return False


_SAFE_TRAILING_TOKENS = frozenset(
    {
        "ro",
        "rw",
        "read-only",
        "read-write",
        "readonly",
        "readwrite",
        "priv",
        "auth",
        "enc",
        "both",
        "import",
        "export",
        "md5",
        "sha",
        "sha1",
        "sha256",
        "sha384",
        "sha512",
        "aes",
        "aes128",
        "aes192",
        "aes256",
        "des",
        "3des",
        "simple",
        "cipher",
        "level",
        "privilege",
        "timeout",
        "expire",
        "in",
        "out",
        "local",
        "remote",
        "read",
        "write",
        "none",
        "any",
        "all",
        "true",
        "false",
        "{",
        "}",
        ";",
        ",",
        "|",
        "group",
        "view",
        "access-class",
        "autocommand",
        "nopassword",
        "one-time",
        "rotary",
        "access-list",
        "acl",
        "source",
        "destination",
        "name",
        "role",
        "service",
        "port",
        "protocol",
        "user",
        "host",
        "description",
        "comment",
        "remark",
        "match",
        "action",
        "set",
        "add",
        "status",
        "mode",
        "type",
        "network",
        "address",
        "mask",
        "netmask",
        "gateway",
        "vlan",
        "area",
        "router",
        "bgp",
        "ospf",
        "disabled",
        "enabled",
        "encrypted",
        "version",
        "prefer",
        "priv-mode",
        "authentication-mode",
        "auth-mode",
        "key-id",
    }
) | frozenset(word.lower() for word in SAFE_VENDOR_KEYWORDS)


def _immediate_trailing_token(line: str, end_pos: int) -> tuple[str, int, int] | None:
    pos = end_pos
    while pos < len(line) and line[pos] in " \t,;":
        pos += 1
    if pos >= len(line) or line[pos] == "#":
        return None
    match = re.match(r'"[^"\n]*"|\'[^\'\n]*\'|[^\s,;]+', line[pos:])
    if match is None:
        return None
    return match.group(0), pos, pos + match.end()


def _is_safe_trailing_token(token: str) -> bool:
    stripped = token.strip()
    if not stripped:
        return True
    if _REDACTED_SECRET_RE.fullmatch(stripped):
        return True
    unquoted = stripped.strip("\"'")
    lower = unquoted.lower()
    if "=" in unquoted:
        key_part = unquoted.split("=", 1)[0].lower()
        if not is_secret_field_name(key_part) and key_part not in {
            "user",
            "username",
        }:
            return True
    if lower in _SAFE_TRAILING_TOKENS or lower in SECRET_KEYWORDS:
        return True
    if re.fullmatch(r"\d{1,3}", unquoted):
        return True
    if stripped.startswith("-") or stripped in {"{", "}", ";", ",", "|"}:
        return True
    return False


_TRAILING_TOKEN_RE = re.compile(
    r'"[^"\n]*"|\'[^\'\n]*\'|[{};,\[\]|]|[^\s{};,\[\]|]+'
)
_TRAILING_PUNCTUATION = frozenset({"[", "]", "{", "}", ";", ",", "|"})
_VERSION_ARG_RE = re.compile(r"(?:v?\d[A-Za-z0-9._()/-]*|[A-Za-z]+-\d[A-Za-z0-9._()/-]*)")
_NUMERIC_ARG_RE = re.compile(r"\d+(?:\.\d+)?")
_SAFE_NUMERIC_PAIR_KEYWORDS = frozenset(
    {"privilege", "rotary", "timeout", "level", "key-id"}
)
_SAFE_IDENTIFIER_PAIR_KEYWORDS = frozenset(
    {
        "access-class",
        "acl",
        "access-list",
        "role",
        "group",
        "view",
        "service-type",
        "authentication-mode",
        "auth-mode",
        "priv-mode",
    }
)
_NTP_KEY_QUALIFIERS = frozenset(
    {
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
)
_ALGORITHM_TOKENS = frozenset(
    {
        "md5",
        "sha",
        "sha1",
        "sha224",
        "sha256",
        "sha384",
        "sha512",
        "aes",
        "aes128",
        "aes192",
        "aes256",
        "des",
        "3des",
        "simple",
        "cipher",
        "encrypted",
        "priv",
        "auth",
    }
)


def _unquote_token(token: str) -> str:
    stripped = token.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in {'"', "'"}:
        return stripped[1:-1]
    return stripped


def _trailing_tokens(line: str, start_pos: int) -> list[tuple[str, int, int]]:
    return [
        (match.group(0), match.start(), match.end())
        for match in _TRAILING_TOKEN_RE.finditer(line, start_pos)
    ]


def _trailing_violation_spans(line: str, end_pos: int) -> list[tuple[int, int]]:
    tokens = _trailing_tokens(line, end_pos)
    bad: list[tuple[int, int]] = []
    index = 0
    while index < len(tokens):
        token, start, end = tokens[index]
        if token.startswith("#"):
            break
        if token in _TRAILING_PUNCTUATION:
            index += 1
            continue
        unquoted = _unquote_token(token)
        lowered = unquoted.lower()
        if lowered == "autocommand":
            # Remaining tokens are the autocommand argument.
            break
        if lowered in {"priv", "auth"}:
            cursor = index + 1
            while cursor < len(tokens):
                next_token = tokens[cursor][0]
                if _REDACTED_SECRET_RE.fullmatch(next_token):
                    break
                next_unquoted = _unquote_token(next_token)
                next_lower = next_unquoted.lower()
                if (
                    next_lower in _ALGORITHM_TOKENS
                    or next_lower in _NTP_KEY_QUALIFIERS
                    or re.fullmatch(r"\d+", next_unquoted)
                ):
                    cursor += 1
                    continue
                break
            if cursor < len(tokens) and _REDACTED_SECRET_RE.fullmatch(
                tokens[cursor][0]
            ):
                index = cursor + 1
                continue
            if cursor < len(tokens):
                bad.append((tokens[cursor][1], tokens[cursor][2]))
                index = cursor + 1
            else:
                index = cursor
            continue
        if lowered in _SAFE_NUMERIC_PAIR_KEYWORDS:
            if index + 1 >= len(tokens):
                index += 1
                continue
            next_unquoted = _unquote_token(tokens[index + 1][0])
            if _NUMERIC_ARG_RE.fullmatch(next_unquoted):
                index += 2
                continue
            bad.append((tokens[index + 1][1], tokens[index + 1][2]))
            index += 2
            continue
        if lowered == "version":
            if index + 1 >= len(tokens):
                index += 1
                continue
            next_unquoted = _unquote_token(tokens[index + 1][0])
            if _VERSION_ARG_RE.fullmatch(next_unquoted):
                index += 2
                continue
            bad.append((tokens[index + 1][1], tokens[index + 1][2]))
            index += 2
            continue
        if lowered in _SAFE_IDENTIFIER_PAIR_KEYWORDS:
            if index + 1 >= len(tokens):
                index += 1
                continue
            if tokens[index + 1][0] in _TRAILING_PUNCTUATION:
                index += 1
                continue
            index += 2
            continue
        if _is_safe_trailing_token(token):
            index += 1
            continue
        bad.append((start, end))
        index += 1
    return bad


def _trailing_violation(line: str, end_pos: int) -> bool:
    return bool(_trailing_violation_spans(line, end_pos))


def _ntp_auth_key_violation(line: str) -> bool:
    match = _NTP_AUTH_KEY_RE.match(line)
    if match is None:
        return False
    rest = match.group(1) or ""
    rest_start = match.start(1) if match.group(1) is not None else len(line)
    tokens = _trailing_tokens(rest, 0)
    value_end: int | None = None
    for token, _start, end in tokens:
        if token.startswith("#"):
            break
        if token in _TRAILING_PUNCTUATION:
            continue
        unquoted = _unquote_token(token)
        lowered = unquoted.lower()
        if lowered in _NTP_KEY_QUALIFIERS or re.fullmatch(r"\d+", unquoted):
            continue
        if _REDACTED_SECRET_RE.fullmatch(token):
            value_end = rest_start + end
            break
        return True
    if value_end is None:
        return True
    return bool(_trailing_violation_spans(line, value_end))


def _redact_dedicated_secret_values(line: str) -> str:
    for pattern in _DEDICATED_SECRET_PATTERNS:
        def replace(match: re.Match[str]) -> str:
            value = match.group(1)
            if _REDACTED_SECRET_RE.fullmatch(value):
                return match.group(0)
            start, end = match.span(1)
            rel_start = start - match.start()
            rel_end = end - match.start()
            whole = match.group(0)
            return whole[:rel_start] + "[LEAK_REDACTED]" + whole[rel_end:]

        line = pattern.sub(replace, line)
    return line


def _redact_secret_values_in_line(line: str) -> str:
    line = _redact_dedicated_secret_values(line)
    for match in _SECRET_LINE_RE.finditer(line):
        value = match.group("value")
        if _REDACTED_SECRET_RE.fullmatch(value):
            continue
        line = line[: match.start("value")] + "[LEAK_REDACTED]"
        break

    edits: list[tuple[int, int]] = []
    for match in _REDACTED_SECRET_SEARCH_RE.finditer(line):
        edits.extend(_trailing_violation_spans(line, match.end()))
    for start, end in sorted(set(edits), reverse=True):
        line = line[:start] + "[LEAK_REDACTED]" + line[end:]
    return line


def _secret_line_violation(line: str) -> bool:
    if _BENIGN_HEADER_RE.fullmatch(line):
        return False
    # Structural SNMP community object headers (F5/JunOS-style blocks).
    if re.match(r"(?i)^\s*(?:sys\s+)?snmp\s+community\s+\S+\s*\{\s*$", line):
        return False
    if re.match(r"(?i)^\s*community\s+/\S+\s*$", line):
        return False
    # NTP key identifiers are references, not key material.
    if re.match(r"(?i)^\s*ntp\s+server\b.*\bkey\s+\d+\b", line):
        return False
    if re.match(r"(?i)^\s*ntp\s+trusted-key\s+\d+\b", line):
        return False
    if _NTP_AUTH_KEY_RE.match(line):
        return _ntp_auth_key_violation(line)
    # BGP route-map/community-list attributes are not credentials.
    if re.match(r"(?i)^\s*(?:set|delete|add|remove)\s+community\b", line):
        return False
    if re.match(r"(?i)^\s*community\s+(?:add|remove|delete|replace)\b", line):
        return False
    if re.match(r"(?i)^\s*community\s+\S+\s+members\b", line):
        return False

    # Mask structural keyword/identifier pairs that are not secret values.
    masked_line = re.sub(
        r"(?i)(\bsnmp-setting\s+)community\s+\S+",
        r"\1communitygroup",
        line,
    )
    masked_line = re.sub(
        r"(?i)(\bauthentication\s+md5\s+)key\s+\d+",
        r"\1keyid",
        masked_line,
    )
    for pattern in _DEDICATED_SECRET_PATTERNS:
        for match in pattern.finditer(masked_line):
            value = match.group(1)
            stripped = value.strip("\"'")
            if _REDACTED_SECRET_RE.fullmatch(value):
                if _trailing_violation(masked_line, match.end(1)):
                    return True
                continue
            if not stripped or stripped.lower() in _SAFE_SECRET_VALUES:
                continue
            return True
    for match in _SECRET_LINE_RE.finditer(masked_line):
        value = match.group("value")
        stripped = value.strip("\"'")
        if _REDACTED_SECRET_RE.fullmatch(value):
            if _trailing_violation(masked_line, match.end()):
                return True
            continue
        # A structural line with no value after a keyword, or a benign flag.
        if not stripped or stripped.lower() in _SAFE_SECRET_VALUES or value == "{":
            continue
        return True
    return False


def _mask_redacted_xml_secret_attrs(line: str) -> str:
    def mask_tag(tag_match: re.Match[str]) -> str:
        tag_text = tag_match.group(0)
        name_match = re.match(r"<\s*([A-Za-z_][\w:.-]*)", tag_text)
        if name_match is None:
            return tag_text
        tag_local = name_match.group(1).split(":")[-1].lower()
        tag_is_secret = (
            is_secret_field_name(tag_local) or tag_local in _XML_SECRET_TAG_NAMES
        )
        changed = False
        has_unredacted_secret_attr = False

        def mask_attr(attr_match: re.Match[str]) -> str:
            nonlocal changed, has_unredacted_secret_attr
            attr_name = attr_match.group(1)
            attr_lower = attr_name.lower()
            raw_value = attr_match.group(2)
            value = raw_value[1:-1].strip()
            attr_is_secret = (
                is_secret_field_name(attr_lower)
                or attr_lower in {"license", "licensekey", "license-key", "credential"}
                or (tag_is_secret and attr_lower in {"value", "val", "data"})
            )
            if not attr_is_secret:
                return attr_match.group(0)
            if not _REDACTED_SECRET_RE.fullmatch(value):
                has_unredacted_secret_attr = True
                return attr_match.group(0)
            changed = True
            return ""

        masked = _XML_ATTR_RE.sub(mask_attr, tag_text)
        if changed:
            masked = re.sub(r"\s+(/?>)$", r"\1", masked)
            if tag_is_secret and not has_unredacted_secret_attr:
                masked = re.sub(
                    r"^(<\s*)[A-Za-z_][\w:.-]*",
                    r"\1__TAG__",
                    masked,
                    count=1,
                )
        return masked

    return _XML_TAG_RE.sub(mask_tag, line)


def _has_unbalanced_quotes(line: str) -> bool:
    def count_quotes(ch: str) -> int:
        count = 0
        escaped = False
        for index, char in enumerate(line):
            if escaped:
                escaped = False
                continue
            if char == "\\":
                escaped = True
                continue
            if char != ch:
                continue
            if ch == "'" and 0 < index < len(line) - 1:
                if line[index - 1].isalnum() and line[index + 1].isalnum():
                    continue
            count += 1
        return count

    return count_quotes('"') % 2 == 1 or count_quotes("'") % 2 == 1


def _fqn_is_ignored(candidate: str, allowlist_lower: set[str]) -> bool:
    lowered = candidate.lower()
    if lowered.endswith((".invalid", ".example")):
        return True
    if PLACEHOLDER_RE.fullmatch(candidate):
        return True
    if lowered in allowlist_lower:
        return True
    if not is_fqdn_like(candidate):
        return True
    return False


def _redact_sensitive_snippet(
    snippet: str,
    compiled_force_patterns: list[re.Pattern[str]],
) -> str:
    snippet = _redact_secret_values_in_line(snippet)
    snippet = _URL_USERINFO_SNIPPET_RE.sub(r"\1[LEAK_REDACTED]@", snippet)
    snippet = _AUTH_SNIPPET_RE.sub(r"\1[LEAK_REDACTED]", snippet)
    snippet = _PEM_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = _MAC_COLON_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = _MAC_DOT_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = _EMAIL_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = FQDN_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = _V4_RE.sub("[LEAK_REDACTED]", snippet)
    snippet = _V6_RE.sub("[LEAK_REDACTED]", snippet)
    for pattern in compiled_force_patterns:
        snippet = pattern.sub("[LEAK_REDACTED]", snippet)
    return snippet


def audit_text(
    text: str,
    filename: str,
    config: CloakConfig,
    allowed_synthetic_ips: set[str] | None = None,
    allowed_synthetic_cidrs: set[str] | None = None,
) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    compiled_force_patterns: list[re.Pattern[str]] = [
        re.compile(pattern, re.IGNORECASE)
        for pattern in config.force_redact_patterns
    ]

    def add(
        line_no: int,
        line: str,
        severity: Severity,
        category: str,
        message: str,
        *,
        redact_value: str | None = None,
    ) -> None:
        raw_snippet = line.strip()
        snippet = _redact_sensitive_snippet(raw_snippet, compiled_force_patterns)
        if category == "unredacted_config_header":
            snippet = re.sub(
                r"(?i)(#config-version=).*$",
                r"\1[LEAK_REDACTED]",
                snippet,
            )
        if category in {"unbalanced_quote", "unredacted_xml_metadata"}:
            snippet = "[LEAK_REDACTED]"
        if redact_value:
            snippet = snippet.replace(redact_value, "[LEAK_REDACTED]")
        if config.redact_interface_names:
            snippet = INTERFACE_TOKEN_RE.sub("[LEAK_REDACTED]", snippet)
        snippet = snippet[:200]
        findings.append(
            AuditFinding(
                file=filename,
                line=line_no,
                severity=severity,
                category=category,
                snippet=snippet,
                message=message,
            )
        )

    allowlist_lower = {word.lower() for word in config.allowlist_words}

    for line_no, line in enumerate(text.splitlines(), start=1):
        # 0. FortiGate #config-version header identifiers.
        stripped_line = line.strip()
        if stripped_line.lower().startswith("#config-version="):
            header_body = stripped_line.split("=", 1)[1]
            segments = header_body.split(":")
            first_segment = segments[0].strip()
            if first_segment and not PLACEHOLDER_RE.fullmatch(first_segment):
                add(
                    line_no,
                    line,
                    "HIGH",
                    "unredacted_config_header",
                    "Unredacted config-version header identifier detected",
                    redact_value=first_segment,
                )
            for segment in segments[1:]:
                if "=" not in segment:
                    continue
                key, value = segment.split("=", 1)
                key_lower = key.strip().lower()
                value = value.strip()
                if not value:
                    continue
                if key_lower in {"user", "username"}:
                    if re.fullmatch(r"USER_\d{4}", value) is None:
                        add(
                            line_no,
                            line,
                            "HIGH",
                            "unredacted_config_header",
                            "Unredacted config-version header identifier detected",
                            redact_value=value,
                        )
                elif key_lower in {
                    "sn",
                    "serial",
                    "serialno",
                    "hostname",
                    "host",
                    "model",
                    "modelname",
                    "platform",
                    "firmware",
                    "fw",
                    "build",
                }:
                    if PLACEHOLDER_RE.fullmatch(value) is None:
                        add(
                            line_no,
                            line,
                            "HIGH",
                            "unredacted_config_header",
                            "Unredacted config-version header identifier detected",
                            redact_value=value,
                        )

        # 1. Unredacted IPv4
        for match in _V4_RE.finditer(line):
            candidate = match.group(1)
            if is_subnet_mask(candidate) or is_wildcard_mask(candidate):
                continue
            try:
                ip = ipaddress.IPv4Address(candidate)
            except ValueError:
                continue
            if _is_exempt_ip(
                ip,
                allowed_synthetic_ips,
                allowed_synthetic_cidrs,
                line=line,
                end_offset=match.end(),
            ):
                continue
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_ipv4",
                "Unredacted IPv4 address detected",
                redact_value=candidate,
            )

        # 2. Unredacted IPv6
        for match in _V6_RE.finditer(line):
            candidate = match.group(1)
            try:
                ip6 = ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            if _is_exempt_ip(
                ip6,
                allowed_synthetic_ips,
                allowed_synthetic_cidrs,
                line=line,
                end_offset=match.end(),
            ):
                continue
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_ipv6",
                "Unredacted IPv6 address detected",
                redact_value=candidate,
            )

        # 3. PEM/cert/key headers
        for pem_match in _PEM_RE.finditer(line):
            add(
                line_no,
                line,
                "CRITICAL",
                "pem_header",
                "Unredacted PEM certificate/key header",
                redact_value=pem_match.group(0),
            )

        # 3b. URL-embedded credentials.
        for url_match in _URL_CREDENTIAL_RE.finditer(line):
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_secret",
                "Unredacted URL-embedded credentials detected",
                redact_value=url_match.group(0),
            )

        # 3c. HTTP Authorization headers.
        for auth_match in _AUTH_HEADER_VIOLATION_RE.finditer(line):
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_secret",
                "Unredacted HTTP Authorization credentials detected",
                redact_value=auth_match.group(0),
            )

        # 3d. Raw / unclosed XML metadata and non-placeholder CDATA.
        has_bad_cdata = any(
            not PLACEHOLDER_RE.fullmatch(body.strip())
            for body in _XML_CDATA_LINE_RE.findall(line)
        )
        if _XML_METADATA_RE.search(line) or has_bad_cdata:
            add(
                line_no,
                line,
                "HIGH",
                "unredacted_xml_metadata",
                "Unredacted XML metadata or CDATA construct detected",
            )

        # 4. Secret/password/ENC/cipher lines.
        masked_xml = _mask_redacted_xml_secret_attrs(line)
        if _secret_line_violation(masked_xml):
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_secret",
                "Secret-bearing line without a REDACTED_SECRET_* placeholder",
            )

        # 4b. XML secret elements.
        for xml_match in _XML_SECRET_RE.finditer(line):
            tag = xml_match.group(1).split(":")[-1].lower()
            inner = xml_match.group(2).strip()
            if not inner:
                continue
            if not (is_secret_field_name(tag) or tag in {"pwd", "credential", "cred"}):
                continue
            if re.fullmatch(r"REDACTED_SECRET_\d{4}", inner.strip("\"'")):
                continue
            add(
                line_no,
                line,
                "CRITICAL",
                "unredacted_secret",
                "Unredacted secret in XML element detected",
                redact_value=inner,
            )

        # 5. User force-redact patterns
        for pattern in compiled_force_patterns:
            for match in pattern.finditer(line):
                add(
                    line_no,
                    line,
                    "CRITICAL",
                    "force_redact_pattern",
                    "Matched configured force-redact pattern",
                    redact_value=match.group(0),
                )

        # 6. High-entropy tokens
        seen_tokens: set[str] = set()
        is_config_header = stripped_line.lower().startswith("#config-version=")
        for match in _HIGH_ENTROPY_TOKEN_RE.finditer(line):
            if is_config_header:
                break
            token = match.group(0)
            if is_high_entropy_secret(token):
                if token not in seen_tokens:
                    seen_tokens.add(token)
                    add(
                        line_no,
                        line,
                        "HIGH",
                        "high_entropy_token",
                        "High-entropy token detected (value redacted)",
                        redact_value=token,
                    )
                continue
            if "/" not in token:
                continue
            for candidate in token.split("/"):
                if not candidate or candidate in seen_tokens:
                    continue
                if not is_high_entropy_secret(candidate):
                    continue
                seen_tokens.add(candidate)
                add(
                    line_no,
                    line,
                    "HIGH",
                    "high_entropy_token",
                    "High-entropy token detected (value redacted)",
                    redact_value=candidate,
                )

        # 7. MAC addresses
        for regex in (_MAC_COLON_RE, _MAC_DOT_RE):
            for match in regex.finditer(line):
                add(
                    line_no,
                    line,
                    "HIGH",
                    "mac_address",
                    "Unredacted MAC address detected",
                    redact_value=match.group(0),
                )

        # 8. Email addresses
        for match in _EMAIL_RE.finditer(line):
            add(
                line_no,
                line,
                "HIGH",
                "email",
                "Unredacted email address detected",
                redact_value=match.group(0),
            )

        # 9. FQDNs / domains
        for match in FQDN_RE.finditer(line):
            candidate = match.group(0)
            start = match.start()
            if start > 0 and line[start - 1] == "@":
                continue
            if _fqn_is_ignored(candidate, allowlist_lower):
                continue
            add(
                line_no,
                line,
                "HIGH",
                "fqdn",
                "Unredacted FQDN detected",
                redact_value=candidate,
            )

        # 10. Unknown quoted strings (single and double quoted)
        for match in _QUOTED_RE.finditer(line):
            inner = (
                match.group(1) if match.group(1) is not None else match.group(2)
            ).strip()
            if not inner:
                continue
            if PLACEHOLDER_RE.fullmatch(inner):
                continue
            if inner.lower() in _SAFE_LOWER or inner.lower() in allowlist_lower:
                continue
            if re.fullmatch(r"\d+(?:[-,]\d+)*", inner):
                continue
            if _is_placeholder_or_allowed_ip(
                inner, allowed_synthetic_ips, allowed_synthetic_cidrs
            ):
                continue
            add(
                line_no,
                line,
                "MEDIUM",
                "unknown_quoted_string",
                "Unknown quoted string (value redacted)",
                redact_value=inner,
            )

        # 11. Unbalanced quotes
        if config.fail_on_unknown_strings and _has_unbalanced_quotes(line):
            add(
                line_no,
                line,
                "MEDIUM",
                "unbalanced_quote",
                "Unbalanced quote detected on line",
            )

        # 12. Unredacted interface names (max-sec / redaction enabled)
        if config.redact_interface_names:
            for match in INTERFACE_TOKEN_RE.finditer(line):
                candidate = match.group(1)
                if PLACEHOLDER_RE.fullmatch(candidate):
                    continue
                add(
                    line_no,
                    line,
                    "HIGH",
                    "unredacted_interface",
                    "Unredacted interface name detected",
                    redact_value=candidate,
                )

    return findings

def audit_files(
    files: dict[str, str],
    config: CloakConfig,
    allowed_synthetic_ips: set[str] | None = None,
    allowed_synthetic_cidrs: set[str] | None = None,
) -> AuditReport:
    findings: list[AuditFinding] = []
    for filename, text in files.items():
        findings.extend(
            audit_text(
                text,
                filename,
                config,
                allowed_synthetic_ips=allowed_synthetic_ips,
                allowed_synthetic_cidrs=allowed_synthetic_cidrs,
            )
        )
    passed = not any(f.severity in ("CRITICAL", "HIGH") for f in findings) and (
        not config.fail_on_unknown_strings
        or not any(f.severity == "MEDIUM" for f in findings)
    )
    return AuditReport(files_checked=len(files), findings=findings, passed=passed)


# Keep shannon_entropy importable from confcloak.audit for compatibility.
__all__ = [
    "AuditFinding",
    "AuditReport",
    "PLACEHOLDER_RE",
    "SAFE_VENDOR_KEYWORDS",
    "audit_files",
    "audit_text",
    "shannon_entropy",
]
