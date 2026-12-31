"""Generate an LLM-ready AI_CONTEXT.md briefing alongside sanitised configs."""

from __future__ import annotations

from confcloak.config import CloakConfig


def render_ai_context_markdown(
    config: CloakConfig,
    detected_vendors: dict[str, str],
) -> str:
    """Render a zero-leakage AI context guide tailored to the exact sanitisation run."""
    priv_pools = ", ".join(f"`{p}`" for p in config.synthetic_private_pools)
    pub_pools = ", ".join(f"`{p}`" for p in config.synthetic_public_pools)
    v6_priv = ", ".join(f"`{p}`" for p in config.synthetic_ipv6_private_pools)
    v6_pub = ", ".join(f"`{p}`" for p in config.synthetic_ipv6_public_pools)

    if config.ip_mode == "topology":
        ip_section = f"""## 2. How IP Addressing Works (Topology-Preserving Mode)

All real IP addresses and subnets have been **shifted into randomly shuffled synthetic ranges** while **preserving full CIDR math, subnet masks, parent/child containment, and cross-device routing**:

- **Internal / Private networks** (originally RFC 1918 / internal space) are mapped into: {priv_pools} (IPv6: {v6_priv}).
  - **Treat these as normal internal/private enterprise networks.** Do **not** flag CGNAT (`100.64.0.0/10`) or Class E (`240.0.0.0/4`) addresses as misconfigurations—they are intentional synthetic placeholders.
- **External / Public networks** (WAN interfaces, public VIPs, VPN peers, external BGP neighbours, internet-facing NAT pools) are mapped into: {pub_pools} (IPv6: {v6_pub}).
  - **Treat these as normal routable public internet IPs.** Do **not** flag `198.18.0.0/15`, `248.0.0.0/6`, or `252.0.0.0/7` as non-routable or misconfigured.
- **Structural addresses & masks are real and unchanged:** `0.0.0.0/0`, `127.0.0.0/8`, `255.255.255.255`, local routing multicast (`224.0.0.0/24` such as OSPF `224.0.0.5` / VRRP `224.0.0.18`), subnet masks (`255.255.255.0`), and wildcard masks (`0.0.0.255`).
- **Global cross-device consistency:** Every file in this folder shares the exact same global IP and symbol mapping. If a router's static route or BGP peer points to a next-hop IP, it matches the exact synthetic interface IP on the peer switch or firewall.
- **Proposing NEW IP ranges, subnets, or host IPs:** Do **not** guess or invent unused IPs inside the existing synthetic translation pools ({priv_pools} / {pub_pools})—doing so risks colliding with real production hosts not shown in these configs. Instead, allocate any **brand-new** subnets, VIPs, or host IPs from RFC 5737 documentation space (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, or IPv6 `2001:db8:ffff::/48`) or clearly labelled placeholders like `<NEW_DMZ_SUBNET>`. `confcloak restore` will intentionally leave them untranslated and list every one of them in `RESTORE_REPORT.md` so the engineer can assign verified free ranges from IPAM."""
    else:
        ip_section = """## 2. How IP Addressing Works (Opaque Token Mode)

All real IP addresses and subnets have been replaced with **opaque sequential tokens** (`IP_0001`, `NET_0001`) so subnet sizes and network topology are intentionally hidden.

- Preserve existing `IP_####` and `NET_####` tokens verbatim when referencing existing addresses or networks.
- Do **not** invent fake tokens in the `IP_####` / `NET_####` format for new addresses; instead use clearly labelled placeholders such as `<NEW_DMZ_VIP_IP>` so the engineer can assign real IPAM addresses."""

    services_note = (
        "Standard well-known services/ports (`HTTPS`, `SSH`, `DNS`, `PING`, `ALL`, etc.) are **preserved**; custom service objects are tokenised (`SVC_####`)."
        if config.preserve_well_known_services
        else "All service names (including well-known services) are tokenised (`SVC_####`)."
    )
    ports_note = (
        "Custom port numbers/ranges are **redacted** (`PORT_####`)."
        if config.redact_custom_ports
        else "Numeric port numbers/ranges are **preserved**."
    )
    ifaces_note = (
        "Physical interface names are **tokenised** (`IFACE_####`)."
        if config.redact_interface_names
        else "Physical interface names (e.g., `port1`, `GigabitEthernet0/0/1`, `ge-0/0/0`) are **preserved**; descriptions and aliases are redacted (`DESC_####`)."
    )
    vlans_note = (
        "Both VLAN names and numeric VLAN IDs are **tokenised** (`VLAN_####`)."
        if config.redact_vlan_ids
        else "VLAN names are **tokenised** (`VLAN_####`); numeric VLAN IDs are **preserved**."
    )

    def md_escape(value: str) -> str:
        return (
            value.replace("\\", "\\\\")
            .replace("`", "\\`")
            .replace("|", "\\|")
        )

    file_rows = "\n".join(
        f"| `{md_escape(fname)}` | `{md_escape(vendor)}` |"
        for fname, vendor in sorted(detected_vendors.items())
    )

    return f"""# AI Analysis Context — ConfCloak Sanitised Network Configurations

> **Read this file before analysing or modifying any configuration in this folder.**

## 1. Purpose & Workflow

The network configuration files in this folder have been deterministically sanitised with **ConfCloak** (`profile: {config.profile}`) so they can be safely analysed and modified by an AI assistant without exposing sensitive internal names, IP space, descriptions, or credentials.

Your modified configurations, CLI snippets, or design recommendations will be fed back into `confcloak restore`, which automatically **reverses placeholders and synthetic IPs back to real production/lab values**. Following the rules below ensures your output restores cleanly without errors.

{ip_section}

## 3. Placeholder Tokens & Redaction Rules

Sensitive identifiers were replaced consistently across all files using structured tokens:

| Token Pattern | Meaning | Reversible? |
|---|---|---|
| `HOST_####` | Device hostname / system name | Yes |
| `OBJ_####` | Address object, group, VIP, tunnel, pool, or custom object | Yes |
| `POL_####` / `RULE_####` | Firewall policy, ACL, route-map, prefix-list, or rule name | Yes |
| `ZONE_####` / `VRF_####` / `VDOM_####` / `PART_####` | Security zone, VRF/VPN-instance, VDOM, or F5 partition | Yes |
| `SVC_####` / `PORT_####` | Custom service object / custom port range | Yes |
| `VLAN_####` / `IFACE_####` / `ASN_####` | VLAN, interface name, or BGP ASN | Yes |
| `DESC_####` / `BANNER_####` | Comment, interface description, remark, SNMP contact/location, or banner | Yes |
| `USER_####` / `FQDN_####` / `EMAIL_####` / `MAC_####` | Username, domain/FQDN, email address, or MAC address | Yes |
| **`REDACTED_SECRET_####`** | **Password, PSK, hash, SNMP community, API key, or PEM cert/key** | **No (one-way stripped)** |

### Active Profile Details (`{config.profile}`)
- **Services:** {services_note}
- **Ports:** {ports_note}
- **Interfaces:** {ifaces_note}
- **VLANs:** {vlans_note}

## 4. Strict Rules for Generating Modified Configs or Recommendations

1. **Preserve existing tokens verbatim.** Never rename, reformat, or renumber existing tokens (`OBJ_0012` must stay `OBJ_0012`, not `OBJ_12` or `object_0012`).
2. **Never invent fake ConfCloak tokens.** Do **not** fabricate new tokens matching `OBJ_####`, `HOST_####`, `POL_####`, etc. (e.g., `OBJ_9999`)—`confcloak restore` treats unknown `CATEGORY_####` tokens as hallucination warnings. For brand-new objects you create, use clear descriptive names like `NEW_APP_VIP` or `NEW_DMZ_POLICY` instead.
3. **Leave `REDACTED_SECRET_####` untouched.** Do **not** replace, delete, or guess passwords, PSKs, SNMP communities, or certificates. Keep existing `REDACTED_SECRET_####` tokens in place (and use `<NEW_SECRET_REQUIRED>` for any brand-new credential your design introduces). The engineer will re-insert lab/production credentials from `RESTORE_REPORT.md`.
4. **Preserve vendor syntax accurately.** Keep exact CLI hierarchy, indentation, block terminators (`next`/`end`, `#`, `{{ }}`), and quoting conventions for each device's vendor so restored configs can be tested directly in a lab.
5. **Do not "fix" synthetic IP ranges.** Synthetic private ({priv_pools}) and public ({pub_pools}) addresses are intentional stand-ins for real enterprise addressing—analyse routing, NAT, ACLs, and security posture as if they were real private/public networks.
6. **Use outside ranges for any NEW IPs/subnets.** For brand-new subnets, VIPs, or host IPs introduced by your solution, use RFC 5737 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) outside the synthetic pools—never guess unused IPs inside existing synthetic subnets—and summarise all new ranges at the end of your response for IPAM assignment.

## 5. Sanitised Files in This Batch

| File | Detected Vendor |
|---|---|
{file_rows}
"""
