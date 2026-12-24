"""FortiGate FortiOS configuration parser."""

from __future__ import annotations

import ipaddress
import re

from confcloak.parsers.base import (
    BUILTIN_ZONES,
    BaseParser,
    SanitizeContext,
)
from confcloak.secrets import is_secret_field_name

_NON_SECRET_KEYS = {"certificate", "ca"}
_DESC_KEYS = {
    "comments",
    "comment",
    "description",
    "alias",
    "sys-location",
    "sys-contact",
    "loc",
    "contact-info",
}
_BANNER_KEYS = {
    "banner",
    "pre-login-banner",
    "post-login-banner",
}
_HOST_KEYS = {"hostname"}
_VDOM_KEYS = {"vdom"}
_DOMAIN_KEYS = {"domain"}
_USER_KEYS = {"user", "username", "users", "usrgrp", "groups"}
_IFACE_KEYS = {"srcintf", "dstintf", "interface", "associated-interface"}
_SERVICE_KEYS = {"service"}
_OBJ_REF_KEYS = {
    "srcaddr",
    "dstaddr",
    "member",
    "poolname",
    "vip",
    "group",
    "server",
    "primary",
    "secondary",
    "remote-gw",
}
_ASN_KEYS = {"as", "remote-as"}
_VLAN_NAME_KEYS = {"vlan-name"}
_VLAN_ID_KEYS = {"vlanid", "vlan-id"}
_PORT_KEYS = {"tcp-portrange", "udp-portrange", "sctp-portrange"}
_SAFE_ENUM_KEYS = {
    "action",
    "status",
    "nat",
    "logtraffic",
    "schedule",
    "mode",
    "type",
    "protocol",
    "proposal",
    "dhgrp",
    "dpd",
    "role",
    "allowaccess",
    "enc-algorithm",
    "auth-algorithm",
    "ip-mode",
    "utm-status",
    "av-profile",
    "ips-sensor",
    "webfilter-profile",
    "application-list",
    "ssl-ssh-profile",
    "profile-protocol-options",
    "inspection-mode",
    "ipsengine-mode",
    "scan-botnet-connections",
    "ssh-filter",
    "pbr",
    "send-deny-packet",
    "capture-packet",
    "auto-asic-offload",
    "tcp-session-without-syn",
    "block-land-attack",
    "policyid",
    "uuid",
    "set-route",
    "src-vdom",
    "dst-vdom",
    "extip",
    "extintf",
    "portforward",
    "ippool",
    "color",
    "icon",
    "visibility",
    "seq-num",
    "fsso",
    "ldap",
    "radius",
    "tacacs-plus",
    "sso",
    "guest",
    "two-factor",
}
_PHYSICAL_IFACE_RE = re.compile(
    r"^(?:port\d+|wan\d*|internal\d*|dmz\d*|mgmt\d*|ha\d*|lan\d*|ssl\w*|"
    r"vlan\d+|tunnel\d+|fortilink\d*|npu\d+.*|vf\d+.*|fabric\d*|x\d+)$",
    re.IGNORECASE,
)
_HEADER_FIELD_RE = re.compile(r"(?i)\b(hostname|host|sn|serial|serialno)=([^:\s]+)")


def _quote_count(text: str) -> int:
    count = 0
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            count += 1
    return count


def _map_value_token(ctx: SanitizeContext, raw: str, category: str) -> str:
    token = raw.strip()
    if not token:
        return raw
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        return f'"{ctx.map_entity(category, inner)}"'
    return ctx.map_entity(category, token)


def _map_secret_token(ctx: SanitizeContext, raw: str) -> str:
    token = raw.strip()
    if not token:
        return raw
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        return f'"{ctx.map_secret(inner)}"'
    return ctx.map_secret(token)


def _map_desc_token(ctx: SanitizeContext, raw: str, category: str) -> str:
    token = raw.strip()
    if not token:
        return raw
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        inner = token[1:-1]
        return f'"{ctx.map_entity(category, inner, remember=False)}"'
    return ctx.map_entity(category, token, remember=False)


def _tokenize_values(raw: str) -> list[str]:
    return re.findall(r'"[^"]*"|\S+', raw)


def _looks_like_ip(token: str) -> bool:
    stripped = token.strip('"')
    try:
        if "/" in stripped:
            ipaddress.ip_network(stripped, strict=False)
            return True
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


class FortiGateParser(BaseParser):
    """Parser for FortiGate FortiOS configuration files."""

    name = "fortigate"

    def _edit_value(self, ctx: SanitizeContext, section: str, raw: str) -> str:
        token = raw.strip()
        quoted = len(token) >= 2 and token[0] == '"' and token[-1] == '"'
        inner = token[1:-1] if quoted else token
        if inner.isdigit():
            return token
        sec = section.lower()
        if "system interface" in sec:
            if _PHYSICAL_IFACE_RE.match(inner):
                mapped = ctx.map_interface(inner)
            else:
                mapped = ctx.map_entity("OBJ", inner)
        elif "firewall address" in sec or "firewall addrgrp" in sec:
            mapped = ctx.map_entity("OBJ", inner)
        elif "vip" in sec or "ippool" in sec:
            mapped = ctx.map_entity("OBJ", inner)
        elif "vpn ipsec phase1-interface" in sec or "vpn ipsec phase2-interface" in sec:
            mapped = ctx.map_entity("OBJ", inner)
        elif "firewall service" in sec:
            mapped = ctx.map_entity("SVC", inner)
        elif "system zone" in sec:
            mapped = ctx.map_entity("ZONE", inner)
        elif "system vdom" in sec:
            mapped = ctx.map_entity("VDOM", inner)
        elif "system admin" in sec or "user local" in sec or "user group" in sec:
            mapped = ctx.map_entity("USER", inner)
        elif "firewall policy" in sec:
            mapped = ctx.map_entity("POL", inner)
        else:
            mapped = ctx.map_entity("OBJ", inner)
        return f'"{mapped}"' if quoted else mapped

    def _name_category(self, section: str) -> str:
        sec = section.lower()
        if "firewall address" in sec or "firewall addrgrp" in sec or "vip" in sec:
            return "OBJ"
        if "ippool" in sec or "vpn ipsec" in sec:
            return "OBJ"
        if "firewall service" in sec:
            return "SVC"
        if "system zone" in sec:
            return "ZONE"
        if "system vdom" in sec:
            return "VDOM"
        if "admin" in sec or "user " in sec:
            return "USER"
        if "firewall policy" in sec:
            return "POL"
        return "OBJ"

    def _map_reference(self, ctx: SanitizeContext, key: str, raw: str, section: str) -> str:
        tokens = _tokenize_values(raw)
        if not tokens:
            return raw
        mapped_tokens: list[str] = []
        for token in tokens:
            quoted_token = (
                len(token) >= 2 and token[0] == '"' and token[-1] == '"'
            )
            inner = token[1:-1] if quoted_token else token
            quoted = inner != token
            lower = inner.lower()
            result = inner
            if key in _USER_KEYS:
                result = ctx.map_entity("USER", inner)
            elif key in _IFACE_KEYS:
                if lower in BUILTIN_ZONES:
                    result = ctx.map_entity("ZONE", inner)
                else:
                    result = ctx.map_interface(inner)
            elif key in _SERVICE_KEYS:
                result = ctx.map_entity("SVC", inner)
            elif key == "group" or key == "member":
                if "service" in section.lower():
                    result = ctx.map_entity("SVC", inner)
                else:
                    result = ctx.map_entity("OBJ", inner)
            elif key == "name":
                category = self._name_category(section)
                result = ctx.map_entity(category, inner)
            elif key == "vip":
                result = ctx.map_entity("OBJ", inner)
            elif key in {"srcaddr", "dstaddr", "poolname"}:
                if lower in {"all", "any"}:
                    result = inner
                else:
                    result = ctx.map_entity("OBJ", inner)
            elif key in _OBJ_REF_KEYS:
                if _looks_like_ip(inner) or lower in {"all", "any"}:
                    result = inner
                else:
                    result = ctx.map_entity("OBJ", inner)
            mapped_tokens.append(f'"{result}"' if quoted else result)
        return " ".join(mapped_tokens)

    def _process_set(self, ctx: SanitizeContext, raw: str, section: str) -> str:
        match = re.match(r"^(\s*)set\s+(\S+)(?:\s+(.*))?$", raw)
        if not match:
            return ctx.scrub_inline_tokens(raw)
        indent, key, rest = match.group(1), match.group(2), match.group(3) or ""
        lower_key = key.lower()
        new_rest = rest

        if (
            is_secret_field_name(lower_key)
            or (lower_key in _NON_SECRET_KEYS)
            or rest.strip().upper().startswith("ENC ")
        ):
            if rest.strip().upper().startswith("ENC "):
                new_rest = ctx.map_secret(rest.strip())
            else:
                new_rest = _map_secret_token(ctx, rest)
        elif lower_key == "name" and "system snmp community" in section.lower():
            new_rest = _map_secret_token(ctx, rest)
        elif lower_key in _DESC_KEYS or lower_key in _BANNER_KEYS:
            is_banner = lower_key in _BANNER_KEYS or "banner" in lower_key
            if is_banner:
                if ctx.config.redact_banners:
                    new_rest = _map_desc_token(ctx, rest, "BANNER")
            elif ctx.config.redact_comments:
                new_rest = _map_desc_token(ctx, rest, "DESC")
        elif lower_key in _HOST_KEYS:
            new_rest = _map_value_token(ctx, rest, "HOST")
        elif lower_key in _VDOM_KEYS:
            new_rest = _map_value_token(ctx, rest, "VDOM")
        elif lower_key in _DOMAIN_KEYS:
            new_rest = _map_value_token(ctx, rest, "FQDN")
        elif lower_key in _ASN_KEYS:
            parts = _tokenize_values(rest)
            new_rest = " ".join(
                ctx.map_asn(part.strip('"'))
                if re.fullmatch(r"\d+(?:\.\d+)?", part.strip('"'))
                else part
                for part in parts
            )
        elif lower_key in _VLAN_ID_KEYS:
            if ctx.config.redact_vlan_ids:
                new_rest = _map_value_token(ctx, rest, "VLAN")
        elif lower_key in _VLAN_NAME_KEYS:
            if ctx.config.redact_vlans:
                new_rest = _map_value_token(ctx, rest, "VLAN")
        elif lower_key in _PORT_KEYS:
            if ctx.config.redact_custom_ports:
                new_rest = _map_value_token(ctx, rest, "PORT")
        elif (
            lower_key in _USER_KEYS
            or lower_key in _IFACE_KEYS
            or lower_key in _SERVICE_KEYS
            or lower_key in _OBJ_REF_KEYS
            or lower_key == "name"
        ):
            new_rest = self._map_reference(ctx, lower_key, rest, section)
        elif lower_key in _SAFE_ENUM_KEYS:
            pass
        else:
            # Unknown values still get universal inline scrubbing below.
            pass

        if rest:
            return f"{indent}set {key} {new_rest}".rstrip()
        return f"{indent}set {key}"

    def sanitize(self, text: str, ctx: SanitizeContext) -> str:
        text = ctx.scrub_pem_blocks(text)
        lines = text.splitlines()
        output: list[str] = []
        config_stack: list[str] = []
        index = 0
        while index < len(lines):
            raw = lines[index]
            stripped = raw.strip()
            section = config_stack[-1] if config_stack else ""

            if stripped.startswith("#config-version="):
                prefix = "#config-version="
                rest = raw.strip()[len(prefix) :]
                mapped_segments: list[str] = []
                for idx, segment in enumerate(rest.split(":")):
                    seg = segment.strip()
                    if not seg:
                        mapped_segments.append("")
                        continue
                    if "=" in seg:
                        key, value = seg.split("=", 1)
                        key_name = key.strip()
                        key_lower = key_name.lower()
                        val = value.strip()
                        if key_lower in {"user", "username"}:
                            val = ctx.map_entity("USER", val)
                        elif key_lower in {"hostname", "host"}:
                            val = ctx.map_entity("HOST", val)
                        elif key_lower in {"sn", "serial", "serialno"}:
                            val = ctx.map_entity("DESC", val, remember=False)
                        elif key_lower in {
                            "model",
                            "modelname",
                            "platform",
                            "firmware",
                            "fw",
                            "build",
                            "version",
                            "device",
                        }:
                            val = ctx.map_entity("DESC", val, remember=False)
                        else:
                            val = ctx.scrub_inline_tokens(val)
                        mapped_segments.append(f"{key_name}={val}")
                    elif idx == 0:
                        mapped_segments.append(
                            ctx.map_entity("DESC", seg, remember=False)
                        )
                    else:
                        mapped_segments.append(ctx.scrub_inline_tokens(seg))
                header = prefix + ":".join(mapped_segments)
                header = ctx.replace_known_symbols(header)
                output.append(ctx.scrub_quoted_strings(header))
                index += 1
                continue

            if stripped.startswith("#"):
                comment_match = re.match(r"^(\s*#+[ \t]*)(.*?)\s*$", raw)
                if (
                    comment_match
                    and comment_match.group(2)
                    and ctx.config.redact_comments
                ):
                    line = comment_match.group(1) + ctx.map_entity(
                        "DESC", comment_match.group(2), remember=False
                    )
                else:
                    line = ctx.scrub_inline_tokens(raw)
                output.append(line)
                index += 1
                continue

            # Multiline quoted cert/key/banner/description blocks.
            if stripped.startswith("set "):
                key_match = re.match(r"^\s*set\s+(\S+)", raw)
                key = key_match.group(1).lower() if key_match else ""
                if _quote_count(raw) % 2 == 1:
                    combined = raw
                    index += 1
                    while index < len(lines) and _quote_count(combined) % 2 == 1:
                        combined += "\n" + lines[index]
                        index += 1
                    first_quote = combined.find('"')
                    last_quote = combined.rfind('"')
                    indent = re.match(r"^\s*", raw).group(0)
                    if first_quote != -1 and last_quote > first_quote:
                        inner = combined[first_quote + 1 : last_quote]
                        suffix = combined[last_quote + 1 :]
                        is_pem = "-----BEGIN" in combined
                        if (
                            is_secret_field_name(key)
                            or key in _NON_SECRET_KEYS
                            or is_pem
                        ):
                            placeholder = ctx.map_secret(inner)
                        elif key in _BANNER_KEYS or "banner" in key:
                            placeholder = (
                                ctx.map_entity("BANNER", inner, remember=False)
                                if ctx.config.redact_banners
                                else inner
                            )
                        else:
                            placeholder = (
                                ctx.map_entity("DESC", inner, remember=False)
                                if ctx.config.redact_comments
                                else inner
                            )
                        output.append(
                            f'{indent}set {key} "{placeholder}"{suffix}'
                        )
                    else:
                        output.append(ctx.scrub_inline_tokens(combined))
                    continue

            if stripped.startswith("config "):
                cfg_section = stripped[len("config ") :].strip()
                config_stack.append(cfg_section)
                line = raw
            elif stripped == "end" or stripped.startswith("end "):
                if config_stack:
                    config_stack.pop()
                line = raw
            elif stripped.startswith("edit "):
                value = stripped[len("edit ") :].strip()
                mapped = self._edit_value(ctx, section, value)
                indent = raw[: len(raw) - len(raw.lstrip())]
                line = f"{indent}edit {mapped}"
            elif stripped == "next" or stripped.startswith("next "):
                line = raw
            elif stripped.startswith("set "):
                line = self._process_set(ctx, raw, section)
            elif stripped.startswith("unset "):
                line = raw
            else:
                line = raw

            if not stripped.startswith("#"):
                line = ctx.replace_known_symbols(line)
            line = ctx.scrub_inline_tokens(line)
            line = ctx.scrub_quoted_strings(line)
            output.append(line)
            index += 1

        result = "\n".join(output)
        if text.endswith("\n"):
            result += "\n"
        return result
