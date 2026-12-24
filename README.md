# confcloak

`confcloak` sanitizes network configuration files for AI-assisted design, vendor support cases,
and lab reproductions — and safely restores reversible placeholders back to production values. It
combines vendor-aware grammar parsers with a post-quantum-safe encrypted mapping vault and an
independent, fail-closed leak audit gate.

> **New to ConfCloak?** See the **[Full End-to-End Workflow & Examples Guide](docs/WORKFLOW.md)** for real **Before / After** FortiGate & Huawei configs, a sample `AI_CONTEXT.md`, and a complete `RESTORE_REPORT.md` checklist.
>
> **Security & Threat Model:** See **[SECURITY.md](SECURITY.md)** for cryptographic details, residual risks, and the high-security operational checklist.

## Overview

- **20 vendor parsers** cover enterprise firewalls, routers, switches, and wireless controllers.
- **Deterministic placeholders** keep cross-device consistency: the same IP, hostname, object,
  policy, or subnet maps to the same synthetic value in every file in a batch.
- **Topology-preserving IP mapping** maps private ranges into `100.64.0.0/10` and public ranges
  into `198.18.0.0/15` first (IPv6 private into `fd00::/8`, public into `2001:db8::/32` / `3fff::/20`).
  For massive enterprise configs, allocations overflow automatically into IANA-reserved pools
  (`240.0.0.0/5` for private IPv4; `248.0.0.0/6` + `252.0.0.0/7` for public IPv4, avoiding `255.x`
  broadcast space), while preserving CIDR prefix lengths and host offsets.
- **Opaque mode** replaces IPs/CIDRs with `IP_0001` / `NET_0001` style tokens instead.
- **Fail-closed audit gate**: every sanitized output is audited before anything is written. If
  any critical/high finding (or MEDIUM finding when `fail_on_unknown_strings` is enabled) remains,
  `clean` exits non-zero and writes no sanitized config.
- **Secrets are one-way by default**: passwords, PSKs, hashes, SNMP communities, and PEM blocks
  become `REDACTED_SECRET_*` tokens whose original values are not stored in the vault unless
  `store_secrets_in_vault` is explicitly enabled for investigations.
- **AI context briefing**: `confcloak clean` automatically writes an `AI_CONTEXT.md` alongside the
  sanitized configs with the active profile, synthetic IP pools, token rules, and file/vendor table
  so you can attach or feed it to your AI assistant together with the configs. Use
  `--no-ai-context` to opt out.

## Security architecture

- **Vault key derivation**: Argon2id (`DEFAULT_KDF_PARAMS`: memory cost 256 MiB, time cost 4,
  parallelism 4) derives a 256-bit AES key from the passphrase and a random per-vault salt.
- **Vault encryption**: AES-256-GCM with a random 96-bit nonce. The full JSON header (KDF
  parameters, salt, nonce) is bound as AEAD associated data, so tampering with header or
  ciphertext is rejected.
- **Per-object deterministic salting**: placeholder identities are keyed by
  HMAC-SHA3-256 over a random 256-bit vault secret and a domain-separated `(category, value)`
  pair. This prevents offline dictionary/equality attacks on the vault while preserving
  repeatable placeholder IDs.
- **Neutral sanitized filenames**: by default `clean` writes sanitized outputs as `FILE_0001.<ext>` (preventing customer/site/hostname leaks via filenames or `AI_CONTEXT.md`) and automatically restores original filenames on `restore` (pass `--preserve-filenames` to opt out).
- **Atomic vault writes** with `0600` permissions, parent-symlink rejection, and permission warnings on open.
- **Failure behavior**: decryption failure, malformed vaults, or an audit failure abort without
  writing sanitized output. `--no-strict` is an explicit opt-out for inspection workflows.
- **No passphrase CLI flag**: passphrases are read from the hidden prompt or
  `CONFCLOAK_PASSPHRASE` (and `CONFCLOAK_NEW_PASSPHRASE` for rotation) to avoid shell history
  and process-list leakage.

## Installation

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync --dev
uv run confcloak --help
```

Or install the CLI entry point into the project environment:

```bash
uv sync
uv run confcloak vendors
```

## IP modes explained: Topology-preserving synthetic IPs vs. Opaque IPs

ConfCloak supports two ways of hiding IP addresses and subnets (`--ip-mode topology` vs `--ip-mode opaque`):

| Mode | What it does | Example input | Example output | Best for |
|---|---|---|---|---|
| **`topology`** (default in all profiles) | Replaces your real networks with **randomly shuffled fake IPs** (private RFC1918 → `100.64.0.0/10` first, public → `198.18.0.0/15` first, IPv6 → `fd00::/8` & `2001:db8::/32` / `3fff::/20`; automatically overflowing into IANA-reserved `240.0.0.0/4` / `3fff::/20` pools for massive configs) while **preserving subnet math, CIDR masks, and parent/child containment**. | `10.50.0.0/16`<br>`10.50.10.0/24`<br>`10.50.10.5`<br>`203.0.113.10` | `100.72.0.0/16`<br>`100.72.10.0/24`<br>`100.72.10.5`<br>`198.19.44.10` | **AI troubleshooting & security audits.** The AI can still verify whether a firewall rule matches a host, spot shadowed/overlapping routes, and trace traffic from FortiGate → Huawei → F5 without knowing a single bit of your real IP space. |
| **`opaque`** (explicit opt-in via `--ip-mode opaque` or JSON config) | Replaces every IP and subnet with a completely **meaningless sequential token** (`IP_0001`, `NET_0001`). Even subnet sizes (`/16` vs `/24`) and whether two hosts share a subnet are hidden. | `10.50.0.0/16`<br>`10.50.10.0/24`<br>`10.50.10.5`<br>`203.0.113.10` | `NET_0001`<br>`NET_0002`<br>`IP_0001`<br>`IP_0002` | **Maximum-secrecy reviews** where you want zero topology or network-size inference (e.g., syntax checks, finding unused objects, or reviewing policy structure). |

**Global cross-folder routing alignment:** when sanitizing a folder containing routers, switches, and firewalls, ConfCloak builds one shared topology map across every file. Summary routes, child subnets, host addresses, and transit next-hops are all aligned globally, so a remapped `/24` on a switch or firewall remains strictly inside the remapped `/16` summary route on a router, host offsets are preserved, and shared next-hops keep identical synthetic IPs on every device.

In both modes:
- Special structural addresses (`0.0.0.0/0`, `127.0.0.0/8`, `255.255.255.255`, `224.0.0.0/24`) and subnet/wildcard masks (`255.255.255.0`, `0.0.0.255`) are preserved so configs remain syntactically valid.
- Mappings are **consistent across all files** in a folder and **reversible** via `confcloak restore`.

---

## Security profiles and configuration

Profiles are selected with `--profile` or stored in `.confcloak.json`.

### Profile comparison with examples

| Setting / Element | Example input | `standard` | `balanced` (default) | `max-sec` |
|---|---|---|---|---|
| **`ip_mode`** | `10.50.10.5/24` | `100.72.10.5/24` (`topology`) | `100.72.10.5/24` (`topology`) | `100.72.10.5/24` (`topology`) |
| **`preserve_well_known_services`** | `set service "HTTPS" "SVC_SAP_PROD"` | `"HTTPS" "SVC_0001"` (`true`) | `"HTTPS" "SVC_0001"` (`true`) | `"SVC_0001" "SVC_0002"` (`false`) |
| **`redact_custom_ports`** | `set tcp-portrange 8443` | `8443` (`false`) | `8443` (`false`) | `PORT_0001` (`true`) |
| **`redact_comments`** | `set comments "Finance ERP"` | `"DESC_0001"` (`true`) | `"DESC_0001"` (`true`) | `"DESC_0001"` (`true`) |
| **`redact_banners`** | `banner motd ^C Acme Corp ^C` | `BANNER_0001` (`true`) | `BANNER_0001` (`true`) | `BANNER_0001` (`true`) |
| **`redact_asns`** | `router bgp 65100` | `router bgp ASN_0001` (`true`) | `router bgp ASN_0001` (`true`) | `router bgp ASN_0001` (`true`) |
| **`redact_vlans`** | `vlan 20 / name CORP_FINANCE` | `VLAN_0001` (`true`) | `VLAN_0001` (`true`) | `VLAN_0001` (`true`) |
| **`redact_vlan_ids`** | `set vlanid 20` | `20` (`false`) | `20` (`false`) | `VLAN_0001` (`true`) |
| **`redact_interface_names`** | `set srcintf "port1"` | `"port1"` (`false`) | `"port1"` (`false`) | `"IFACE_0001"` (`true`) |
| **`strict_audit`** | Any leaked IP/secret/FQDN | **Blocked** (`true`) | **Blocked** (`true`) | **Blocked** (`true`) |
| **`fail_on_unknown_strings`** | Unrecognized `"Some Text"` | Warn only (`false`) | **Blocked** (`true`) | **Blocked** (`true`) |
| **`store_secrets_in_vault`** | `set psksecret ENC ...` | One-way `REDACTED_SECRET_0001` (`false`) | One-way `REDACTED_SECRET_0001` (`false`) | One-way `REDACTED_SECRET_0001` (`false`) |

### Side-by-side config example (Raw vs. `balanced` vs. `max-sec`)

**Raw FortiGate input:**
```text
config system global
    set hostname "ACME-MEL-FW01"
end
config firewall service custom
    edit "SVC_SAP_PROD"
        set tcp-portrange 8443
    next
end
config firewall address
    edit "CORP_FINANCE_NET"
        set subnet 10.50.10.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "Allow-Finance-SAP"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "CORP_FINANCE_NET"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SVC_SAP_PROD"
        set comments "Approved by John Smith - CHG00421"
    next
end
```

**Sanitized with `--profile balanced` (AI can still trace subnets, ports & interfaces):**
```text
config system global
    set hostname "HOST_0001"
end
config firewall service custom
    edit "SVC_0001"
        set tcp-portrange 8443
    next
end
config firewall address
    edit "OBJ_0001"
        set subnet 100.72.10.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "POL_0001"
        set srcintf "port1"
        set dstintf "port2"
        set srcaddr "OBJ_0001"
        set dstaddr "all"
        set action accept
        set service "HTTPS" "SVC_0001"
        set comments "DESC_0001"
    next
end
```

**Sanitized with `--profile max-sec` (synthetic topology preserved, custom ports and interface names redacted):**
```text
config system global
    set hostname "HOST_0001"
end
config firewall service custom
    edit "SVC_0001"
        set tcp-portrange PORT_0001
    next
end
config firewall address
    edit "OBJ_0001"
        set subnet 100.72.10.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name "POL_0001"
        set srcintf "IFACE_0001"
        set dstintf "IFACE_0002"
        set srcaddr "OBJ_0001"
        set dstaddr "OBJ_0002"
        set action accept
        set service "SVC_0002" "SVC_0001"
        set comments "DESC_0001"
    next
end
```

---

### `.confcloak.json` configuration reference

Generate a starter JSON config for any profile:

```bash
uv run confcloak config init -o .confcloak.json --profile balanced
```

| JSON field | Type | Description |
|---|---|---|
| `profile` | `"max-sec" \| "balanced" \| "standard"` | Base preset profile. Any fields set explicitly in JSON override the base profile. |
| `ip_mode` | `"topology" \| "opaque"` | `"topology"` uses shuffled synthetic subnets preserving CIDR math; `"opaque"` uses `IP_0001` / `NET_0001`. |
| `preserve_well_known_services` | `bool` | When `true`, keeps standard services (`HTTPS`, `SSH`, `DNS`, `PING`, `ALL`) so AI can evaluate security posture; custom services are always redacted. |
| `redact_custom_ports` | `bool` | When `true`, replaces custom port ranges (e.g. `8443`) with `PORT_0001`. |
| `redact_comments` | `bool` | Redacts descriptions, comments, remarks, and SNMP contact/location fields (`DESC_0001`). |
| `redact_banners` | `bool` | Redacts login/MOTD banners (`BANNER_0001`). |
| `redact_asns` | `bool` | Redacts BGP Autonomous System Numbers (`ASN_0001`). |
| `redact_vlans` | `bool` | Redacts VLAN names (`VLAN_0001`). |
| `redact_vlan_ids` | `bool` | When `true`, also redacts numeric VLAN IDs. |
| `redact_interface_names` | `bool` | When `true`, redacts physical interface names (`port1`, `GigabitEthernet0/1`) to `IFACE_0001`. |
| `strict_audit` | `bool` | Fail-closed mode: refuses to write sanitized files if the independent Leak Audit Gate fails. |
| `fail_on_unknown_strings` | `bool` | When `true`, unrecognized quoted strings fail the audit gate instead of warning. |
| `store_secrets_in_vault` | `bool` | Default `false` (recommended): passwords/PSKs/keys are one-way stripped and never stored in plaintext even inside the encrypted vault. |
| `allowlist_words` | `list[str]` | Safe non-sensitive terms (e.g., vendor keywords or generic labels) exempted from unknown-string warnings. |
| `force_redact_patterns` | `list[str]` | Regexes or company/customer terms (e.g., `["ACME", "ProjectFalcon", "CHG\\d+"]`) that **must** always be redacted and will fail the audit gate if missed. Invalid regexes fail closed at config load. |
| `synthetic_private_pools` | `list[str]` | IPv4 CIDR pools used for private topology mappings, allocated in order. Defaults to `["100.64.0.0/10", "240.0.0.0/5"]` (~138M IPs). Must be non-empty valid IPv4 CIDRs. |
| `synthetic_public_pools` | `list[str]` | IPv4 CIDR pools used for public topology mappings, allocated in order. Defaults to `["198.18.0.0/15", "248.0.0.0/6", "252.0.0.0/7"]` (~100M IPs; avoids `255.x` broadcast space). Must be non-empty valid IPv4 CIDRs. |
| `synthetic_ipv6_private_pools` | `list[str]` | IPv6 CIDR pools used for private IPv6 topology mappings. Defaults to `["fd00::/8"]`. Must be non-empty valid IPv6 CIDRs. |
| `synthetic_ipv6_public_pools` | `list[str]` | IPv6 CIDR pools used for public IPv6 topology mappings, allocated in order. Defaults to `["2001:db8::/32", "3fff::/20"]` (RFC 3849 + RFC 9637). Must be non-empty valid IPv6 CIDRs. |

#### Large synthetic IP pools for enterprises

By default, ConfCloak allocates from `100.64.0.0/10` and `198.18.0.0/15` first and overflows
automatically into the IANA-reserved `240.0.0.0/4` space (`240.0.0.0/5` for private IPv4,
`248.0.0.0/6` + `252.0.0.0/7` for public IPv4) and `3fff::/20` for public IPv6, providing
~238M+ synthetic IPv4 addresses out of the box while still avoiding overlap with real collected
networks:

```json
{
  "profile": "balanced",
  "synthetic_private_pools": ["100.64.0.0/10", "240.0.0.0/5"],
  "synthetic_public_pools": ["198.18.0.0/15", "248.0.0.0/6", "252.0.0.0/7"],
  "synthetic_ipv6_private_pools": ["fd00::/8"],
  "synthetic_ipv6_public_pools": ["2001:db8::/32", "3fff::/20"]
}
```

Multiple unused `/8` pools (for example `["240.0.0.0/8", "241.0.0.0/8"]`) are also supported.
Configured pools are persisted in the encrypted vault so `restore` can identify and flag
newly added synthetic IPs for manual IPAM assignment later.

#### Example `.confcloak.json` per security level

**`max-sec` (highest secrecy — strict redaction, preserving synthetic IP topology by default):**
```json
{
  "profile": "max-sec",
  "ip_mode": "topology",
  "preserve_well_known_services": false,
  "redact_custom_ports": true,
  "redact_comments": true,
  "redact_banners": true,
  "redact_asns": true,
  "redact_vlans": true,
  "redact_vlan_ids": true,
  "redact_interface_names": true,
  "strict_audit": true,
  "fail_on_unknown_strings": true,
  "store_secrets_in_vault": false,
  "allowlist_words": [],
  "force_redact_patterns": ["ACME", "CORP_INTERNAL"]
}
```

`max-sec` defaults to `"ip_mode": "topology"`; use `--ip-mode opaque` or set `"ip_mode": "opaque"` in JSON as an explicit opt-in when token-only IP redaction is required.

**`balanced` (recommended default — full AI policy/routing analysis with strict leak protection):**
```json
{
  "profile": "balanced",
  "ip_mode": "topology",
  "preserve_well_known_services": true,
  "redact_custom_ports": false,
  "redact_comments": true,
  "redact_banners": true,
  "redact_asns": true,
  "redact_vlans": true,
  "redact_vlan_ids": false,
  "redact_interface_names": false,
  "strict_audit": true,
  "fail_on_unknown_strings": true,
  "store_secrets_in_vault": false,
  "allowlist_words": [],
  "force_redact_patterns": ["ACME"]
}
```

**`standard` (relaxed unknown-string gate — still blocks all CRITICAL/HIGH leaks):**
```json
{
  "profile": "standard",
  "ip_mode": "topology",
  "preserve_well_known_services": true,
  "redact_custom_ports": false,
  "redact_comments": true,
  "redact_banners": true,
  "redact_asns": true,
  "redact_vlans": true,
  "redact_vlan_ids": false,
  "redact_interface_names": false,
  "strict_audit": true,
  "fail_on_unknown_strings": false,
  "store_secrets_in_vault": false,
  "allowlist_words": [],
  "force_redact_patterns": []
}
```

`clean` auto-discovers `.confcloak.json` or `confcloak.json` next to the vault unless `--config`
is given. CLI flags such as `--ip-mode`, `--redact-custom-ports`, and `--strict/--no-strict`
override config values.

## Supported vendors (20)

| Vendor | Parser engine |
|---|---|
| `fortigate` | `fortigate` |
| `huawei` | `huawei_comware` |
| `h3c_comware` | `huawei_comware` |
| `f5` | `brace` |
| `juniper` | `brace` |
| `nokia_sros` | `brace` |
| `vyos_edgeos` | `brace` |
| `paloalto` | `set_cli` |
| `checkpoint` | `set_cli` |
| `mikrotik` | `set_cli` |
| `extreme` | `set_cli` |
| `cisco_ios` | `ios_family` |
| `cisco_nxos` | `ios_family` |
| `cisco_asa` | `ios_family` |
| `arista` | `ios_family` |
| `aruba` | `ios_family` |
| `dell_os10` | `ios_family` |
| `sonicwall` | `ios_family` |
| `sophos` | `ios_family` |
| `watchguard` | `generic` (XML-aware) |

Vendor detection is automatic (`--vendor auto`); a specific parser can be forced with
`--vendor <name>`. Generic XML and text fallbacks are also available.

## CLI usage

```bash
export CONFCLOAK_PASSPHRASE='use-a-strong-passphrase'
# Or omit it to be prompted securely without echo.

# Create an encrypted vault (and optional starter config)
uv run confcloak init --dir ./case-123 --profile balanced --write-config

# Sanitize a single config and emit a JSON audit report
uv run confcloak clean ./case-123/fw.conf \
  --vault ./case-123/.confcloak.vault \
  -o ./case-123/fw.sanitized.conf \
  --report ./case-123/audit.json

# Sanitize an entire directory tree (output defaults to <input>/sanitized)
# (also writes <out>/AI_CONTEXT.md; pass --no-ai-context to skip it)
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault

# Fail-closed rejection test / override
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault --strict
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault --no-strict

# Force a specific parser/profile/IP mode
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault \
  --vendor fortigate --profile max-sec --ip-mode opaque --redact-custom-ports

# Standalone audit of original or sanitized files (pass --vault to verify topology synthetic IPs)
uv run confcloak audit ./configs --profile balanced --report ./audit.json
uv run confcloak audit ./configs/sanitized --vault ./case-123/.confcloak.vault --profile balanced

# Restore reversible placeholders/IPs (REDACTED_SECRET_* stays redacted)
# Automatically writes ./case-123/fw.restored.conf.restore-report.md
uv run confcloak restore ./case-123/fw.sanitized.conf \
  --vault ./case-123/.confcloak.vault \
  -o ./case-123/fw.restored.conf

# Restore a directory (auto-writes <out_dir>/RESTORE_REPORT.md), or customize/skip the report
uv run confcloak restore ./case-123/sanitized \
  --vault ./case-123/.confcloak.vault \
  --report ./case-123/restore-checklist.md
uv run confcloak restore ./case-123/fw.sanitized.conf \
  --vault ./case-123/.confcloak.vault --no-report

# Inspect the vault and resolve a placeholder or synthetic IP
uv run confcloak vault info --vault ./case-123/.confcloak.vault
uv run confcloak vault lookup HOST_0001 --vault ./case-123/.confcloak.vault
uv run confcloak vault lookup 100.114.49.1 --vault ./case-123/.confcloak.vault

# Rotate the vault passphrase (prompts for old/new, or use env vars)
export CONFCLOAK_NEW_PASSPHRASE='new-strong-passphrase'
uv run confcloak vault rotate-passphrase --vault ./case-123/.confcloak.vault

# List parser engines for all supported vendors
uv run confcloak vendors
```

`restore` prints a summary including replacements made, untouched `REDACTED_SECRET_*` tokens,
new/untranslated IPs requiring IPAM assignment, and a prominent warning listing any
unknown/hallucinated placeholders that were not found in the vault.

### Restore report and new AI-added IPs

By default `restore` also writes a Markdown checklist report atomically with `0600` permissions:
single-file restores write `<out_path>.restore-report.md`, and directory restores write
`<out_dir>/RESTORE_REPORT.md`. Use `--report <path>` to choose a custom path or `--no-report` to
disable it.

Brand-new AI-proposed IPs and ranges — for example from RFC 5737 space (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`) or unmapped synthetic IPs, including IPs that fall inside an
already mapped synthetic subnet — are **intentionally left untranslated** to prevent IPAM
collisions. `restore` lists every one of them in
`New / Untranslated IPs Requiring Real IPAM Assignment` in `RESTORE_REPORT.md` with checkboxes,
line numbers, and context so the engineer can assign verified free IPs/ranges from IPAM before
lab or production use. The report also includes:

- **Secrets Requiring Re-Insertion**: a Markdown checklist and table with file, line, token, and
  redacted config line for one-way `REDACTED_SECRET_*` values (passwords, PSKs, SNMP communities,
  certificates) that must be restored manually.
- **Warnings**: hallucinated/unknown placeholders with exact line numbers.

## License

Licensed under the [GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE).
