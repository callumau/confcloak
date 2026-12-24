"""XML configuration sanitizer and universal fallback parser."""

from __future__ import annotations

import ipaddress
import re

from confcloak.audit import PLACEHOLDER_RE, SAFE_VENDOR_KEYWORDS
from confcloak.ip_mapper import (
    is_special_ipv4,
    is_special_ipv6,
    is_synthetic_ipv4,
    is_synthetic_ipv6,
)
from confcloak.parsers.base import (
    BUILTIN_ZONES,
    WELL_KNOWN_SERVICES,
    BaseParser,
    SanitizeContext,
)
from confcloak.secrets import is_secret_field_name

_SAFE_LOWER = frozenset(word.lower() for word in SAFE_VENDOR_KEYWORDS)
_PURE_NUMBER_RE = re.compile(r"\d+(?:[-,]\d+)*")
_DESC_KEYS = frozenset(
    {
        "description",
        "comment",
        "alias",
        "remark",
        "location",
        "contact",
        "organization",
        "org",
        "company",
        "customer",
        "site",
        "owner",
        "serial",
        "serial-number",
        "serialno",
        "model",
        "chassis",
    }
)
_COMMENT_DESC_KEYS = frozenset(
    {"description", "comment", "alias", "remark", "location", "contact"}
)
_XML_SECRET_TAGS = frozenset(
    {
        "pwd",
        "passwd",
        "pass",
        "credential",
        "cred",
        "apikey",
        "token",
        "secret",
        "psk",
        "presharedkey",
        "sharedkey",
    }
)

_TAG_CATEGORIES: dict[str, str] = {
    "hostname": "HOST",
    "host-name": "HOST",
    "system-name": "HOST",
    "sysname": "HOST",
    "firewall-name": "HOST",
    "fqdn": "FQDN",
    "domain": "FQDN",
    "domain-name": "FQDN",
    "description": "DESC",
    "comment": "DESC",
    "alias": "DESC",
    "remarks": "DESC",
    "banner": "BANNER",
    "user": "USER",
    "username": "USER",
    "password": "SECRET",
    "passwd": "SECRET",
    "secret": "SECRET",
    "preshared-key": "SECRET",
    "pre-shared-key": "SECRET",
    "shared-key": "SECRET",
    "shared-secret": "SECRET",
    "passphrase": "SECRET",
    "psk": "SECRET",
    "private-key": "SECRET",
    "key": "SECRET",
    "auth-key": "SECRET",
    "cipher": "SECRET",
    "community": "SECRET",
    "serial": "DESC",
    "serialnumber": "DESC",
    "serial-number": "DESC",
    "serialno": "DESC",
    "model": "DESC",
    "firmware": "DESC",
    "firmwareversion": "DESC",
    "firmware-version": "DESC",
    "license": "SECRET",
    "licensekey": "SECRET",
    "license-key": "SECRET",
    "credential": "SECRET",
    "name": "OBJ",
    "zone": "ZONE",
    "sourcezone": "ZONE",
    "destinationzone": "ZONE",
    "from": "ZONE",
    "to": "ZONE",
    "source": "OBJ",
    "destination": "OBJ",
    "member": "OBJ",
    "service": "SVC",
    "location": "DESC",
    "contact": "DESC",
}

_SECRET_ATTR_NAMES = {
    "password",
    "passwd",
    "secret",
    "preshared-key",
    "pre-shared-key",
    "shared-key",
    "shared-secret",
    "passphrase",
    "psk",
    "private-key",
    "key",
    "auth-key",
    "cipher",
    "community",
}
_HOST_ATTR_NAMES = {"hostname", "host-name", "system-name", "sysname", "firewall-name", "host"}
_FQDN_ATTR_NAMES = {"fqdn", "domain", "domain-name"}
_DESC_ATTR_NAMES = {"description", "comment", "alias", "remarks"}
_USER_ATTR_NAMES = {"user", "username"}
_TAG_OPEN_RE = re.compile(r"<\s*([A-Za-z_][\w:.-]*)")
_ATTR_RE = re.compile(
    r'(?P<name>[A-Za-z_][A-Za-z0-9_.:-]*)\s*=\s*(?P<value>"[^"]*"|\'[^\']*\')'
)
_TAG_SCAN_RE = re.compile(r"<\s*(/?)\s*([A-Za-z_][\w:.-]*)[^>]*>")


def _enclosing_tag(text: str, pos: int) -> str:
    stack: list[str] = []
    for match in _TAG_SCAN_RE.finditer(text, 0, pos):
        closing, name = match.group(1), match.group(2).lower()
        if closing:
            if stack and stack[-1] == name:
                stack.pop()
            elif name in stack:
                while stack and stack.pop() != name:
                    pass
        else:
            if not match.group(0).rstrip().endswith("/>"):
                stack.append(name)
    return stack[-1] if stack else ""


def _is_placeholder(value: str) -> bool:
    return PLACEHOLDER_RE.fullmatch(value.strip()) is not None


def _is_safe_value(ctx: SanitizeContext, value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if _is_placeholder(stripped):
        return True
    if ctx.is_allowlisted(stripped):
        return True
    lowered = stripped.lower()
    if (
        lowered in _SAFE_LOWER
        or lowered in WELL_KNOWN_SERVICES
        or lowered in BUILTIN_ZONES
    ):
        return True
    if _PURE_NUMBER_RE.fullmatch(stripped):
        return True
    try:
        if "/" in stripped:
            net = ipaddress.ip_network(stripped, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                return is_synthetic_ipv4(net.network_address) or is_special_ipv4(
                    net.network_address
                )
            return is_synthetic_ipv6(net.network_address) or is_special_ipv6(
                net.network_address
            )
        ip = ipaddress.ip_address(stripped)
        if isinstance(ip, ipaddress.IPv4Address):
            return is_synthetic_ipv4(ip) or is_special_ipv4(ip)
        return is_synthetic_ipv6(ip) or is_special_ipv6(ip)
    except ValueError:
        return False


def _local_tag(tag: str) -> str:
    return tag.split(":")[-1].lower()


def _tag_is_secret(tag: str) -> bool:
    lower = _local_tag(tag)
    if lower in _TAG_CATEGORIES:
        return _TAG_CATEGORIES[lower] == "SECRET"
    return is_secret_field_name(lower) or lower in _XML_SECRET_TAGS


def _looks_like_ip_or_cidr(value: str) -> bool:
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _attr_category(tag: str, attr: str) -> str | None:
    attr_lower = attr.lower()
    if attr_lower in _HOST_ATTR_NAMES:
        return "HOST"
    if attr_lower in {
        "serial",
        "serialnumber",
        "serial-number",
        "model",
        "firmware",
        "firmwareversion",
        "firmware-version",
    }:
        return "DESC"
    if attr_lower in {"license", "licensekey", "license-key", "credential"}:
        return "SECRET"
    if attr_lower in _FQDN_ATTR_NAMES:
        return "FQDN"
    if attr_lower in _DESC_ATTR_NAMES:
        return "DESC"
    if attr_lower in _USER_ATTR_NAMES:
        return "USER"
    if is_secret_field_name(attr_lower):
        return "SECRET"
    if attr_lower == "banner":
        return "BANNER"
    if attr_lower == "name":
        tag_lower = tag.lower()
        if "zone" in tag_lower:
            return "ZONE"
        if "rule" in tag_lower or "policy" in tag_lower or "acl" in tag_lower:
            return "POL"
        if "user" in tag_lower or "admin" in tag_lower or "account" in tag_lower:
            return "USER"
        if "service" in tag_lower:
            return "SVC"
        if "vrf" in tag_lower:
            return "VRF"
        if "vlan" in tag_lower:
            return "VLAN"
        if "interface" in tag_lower or "iface" in tag_lower:
            return "IFACE"
        return "OBJ"
    if attr_lower == "vlan":
        return "VLAN"
    if attr_lower in {"vrf", "vrf-name"}:
        return "VRF"
    return None


class GenericParser(BaseParser):
    """Parser for XML-based firewall configs and generic line fallback."""

    name = "generic"

    def _sanitize_xml(self, text: str, ctx: SanitizeContext) -> str:
        # Remove declarations/doctype/comments/PIs so no unredacted metadata remains.
        text = re.sub(r"<\?xml[^>]*\?>", "", text, flags=re.IGNORECASE)
        text = re.sub(r"<\?.*?\?>", "", text, flags=re.DOTALL)
        text = re.sub(r"<!DOCTYPE[^>]*>", "", text, flags=re.IGNORECASE)
        text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)

        def replace_cdata(match: re.Match[str]) -> str:
            body = match.group(1)
            stripped = body.strip()
            if not stripped or _is_placeholder(stripped):
                return match.group(0)
            tag = _enclosing_tag(match.string, match.start())
            if _tag_is_secret(tag):
                mapped = ctx.map_secret(stripped)
            elif ctx.config.redact_comments:
                mapped = ctx.map_entity("DESC", stripped, remember=False)
            else:
                mapped = ctx.scrub_inline_tokens(stripped)
            return f"<![CDATA[{mapped}]]>"

        text = re.sub(
            r"<!\[CDATA\[(.*?)\]\]>",
            replace_cdata,
            text,
            flags=re.DOTALL,
        )

        element_re = re.compile(
            r"<\s*([A-Za-z_][\w:.-]*)(?:\s[^>]*)?>([^<]*)</\s*\1\s*>",
            re.IGNORECASE | re.DOTALL,
        )

        def replace_element(match: re.Match[str]) -> str:
            tag = match.group(1)
            local = _local_tag(tag)
            content = match.group(2)
            stripped = content.strip()
            if not stripped or _is_placeholder(stripped):
                return match.group(0)
            if is_secret_field_name(local) or local in _XML_SECRET_TAGS:
                mapped = ctx.map_secret(stripped)
            else:
                category = _TAG_CATEGORIES.get(local)
                if category == "SECRET":
                    mapped = ctx.map_secret(stripped)
                elif category == "DESC":
                    if not ctx.config.redact_comments:
                        return match.group(0)
                    mapped = ctx.map_entity("DESC", stripped, remember=False)
                elif category == "BANNER":
                    if not ctx.config.redact_banners:
                        return match.group(0)
                    mapped = ctx.map_entity("BANNER", stripped, remember=False)
                elif category is not None:
                    mapped = ctx.map_entity(
                        category,
                        stripped,
                        remember=category not in {"DESC", "BANNER"},
                    )
                else:
                    if _looks_like_ip_or_cidr(stripped) or _is_safe_value(ctx, stripped):
                        return match.group(0)
                    mapped = ctx.map_entity("DESC", stripped, remember=False)
            opening_end = match.group(0).find(">") + 1
            closing_start = match.group(0).rfind("</")
            return (
                match.group(0)[:opening_end]
                + mapped
                + match.group(0)[closing_start:]
            )

        text = element_re.sub(replace_element, text)

        def process_tag(token: str) -> str:
            if token.startswith(("</", "<!", "<?")):
                return token
            tag_match = _TAG_OPEN_RE.match(token)
            if not tag_match:
                return token
            tag = tag_match.group(1)

            def replace_attr(attr_match: re.Match[str]) -> str:
                attr_name = attr_match.group("name")
                raw_value = attr_match.group("value")
                quote = raw_value[0]
                value = raw_value[1:-1]
                if not value.strip():
                    return attr_match.group(0)
                category = _attr_category(tag, attr_name)
                if (
                    _tag_is_secret(tag)
                    and attr_name.lower() in {"value", "val", "data"}
                ):
                    category = "SECRET"
                if category is not None:
                    if category == "SECRET":
                        mapped = ctx.map_secret(value.strip())
                    elif category == "DESC" and not ctx.config.redact_comments:
                        return attr_match.group(0)
                    elif category == "BANNER" and not ctx.config.redact_banners:
                        return attr_match.group(0)
                    elif category == "IFACE":
                        mapped = ctx.map_interface(value.strip())
                        if not _is_safe_value(ctx, mapped):
                            mapped = ctx.map_entity(
                                "IFACE", value.strip(), remember=False
                            )
                    else:
                        mapped = ctx.map_entity(
                            category,
                            value.strip(),
                            remember=category not in {"DESC", "BANNER"},
                        )
                elif _is_safe_value(ctx, value):
                    mapped = value
                else:
                    mapped = ctx.map_entity("DESC", value.strip(), remember=False)
                return f"{attr_name}={quote}{mapped}{quote}"

            token = _ATTR_RE.sub(replace_attr, token)
            return ctx.scrub_inline_tokens(token)

        tokens = re.split(r"(<[^>]+>)", text)
        output: list[str] = []
        for token in tokens:
            if not token:
                continue
            if token.startswith("<") and token.endswith(">"):
                output.append(process_tag(token))
            else:
                scrubbed = ctx.replace_known_symbols(token)
                scrubbed = ctx.scrub_inline_tokens(scrubbed)
                scrubbed = ctx.scrub_quoted_strings(scrubbed, "DESC")
                output.append(scrubbed)
        return "".join(output)

    def _preprocess_generic(self, text: str, ctx: SanitizeContext) -> str:
        key_value_re = re.compile(
            r'^\s*(?P<key>[A-Za-z][A-Za-z0-9_-]*)\s*(?:[:=]\s*|\s+)'
            r'(?P<val>"[^"]*"|\'[^\']*\'|\S+)(?P<rest>.*)$'
        )
        lines: list[str] = []
        for raw in text.splitlines():
            match = key_value_re.match(raw)
            if not match:
                lines.append(raw)
                continue
            key = match.group("key").lower()
            token = match.group("val")
            quoted = (
                len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}
            )
            inner = token[1:-1] if quoted else token

            mapped: str | None = None
            if key in {"hostname", "host-name", "sysname", "system-name", "firewall-name"}:
                mapped = ctx.map_entity("HOST", inner)
            elif key in {"domain", "domain-name", "fqdn"}:
                mapped = ctx.map_entity("FQDN", inner)
            elif key in _DESC_KEYS:
                if ctx.config.redact_comments or key not in _COMMENT_DESC_KEYS:
                    mapped = ctx.map_entity("DESC", inner, remember=False)
            elif key in {"banner", "message"}:
                if ctx.config.redact_banners:
                    mapped = ctx.map_entity("BANNER", inner, remember=False)
            elif is_secret_field_name(key):
                mapped = ctx.map_secret(inner)
            elif key in {"user", "username"}:
                mapped = ctx.map_entity("USER", inner)
            elif key == "name":
                mapped = ctx.map_entity("OBJ", inner)
            elif key in {"autonomous-system", "as-number", "peer-as", "remote-as"}:
                if re.fullmatch(r"\d+(?:\.\d+)?", inner):
                    mapped = ctx.map_asn(inner)
            if mapped is None:
                lines.append(raw)
                continue
            value_text = f"{token[0]}{mapped}{token[0]}" if quoted else mapped
            lines.append(raw[: match.start("val")] + value_text + raw[match.end("val") :])
        result = "\n".join(lines)
        if text.endswith("\n"):
            result += "\n"
        return result

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        text = ctx.scrub_pem_blocks(text)
        if "<" in text and "</" in text and re.search(
            r"<[A-Za-z_][\w:.-]*(?:\s[^>]*)?>", text
        ):
            return self._sanitize_xml(text, ctx)
        from confcloak.parsers.ios_family import IosFamilyParser

        preprocessed = self._preprocess_generic(text, ctx)
        return IosFamilyParser().sanitize(preprocessed, ctx)
