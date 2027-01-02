# ConfCloak

Sanitise network configs before sharing them with AI assistants or vendor support, then safely restore reversible placeholders back to production values.

ConfCloak combines **20 vendor-aware parsers**, a **local encrypted vault**, and an **independent fail-closed leak audit gate**.

- **[Interactive Operator Docs (`docs/index.html`)](docs/index.html)** — Pylora-style knowledge base with Windows/Linux/macOS copy-paste setup guides, visual diagrams, and cyber review report.
- **[End-to-End Workflow & Examples](docs/WORKFLOW.md)** — real Before/After FortiGate & Huawei configs, `AI_CONTEXT.md`, and `RESTORE_REPORT.md`.
- **[Security & Threat Model](SECURITY.md)** — crypto details, residual risks, and high-security operational checklist.

## Key features

- **Topology-preserving IP mapping:** Remaps private IPs into `100.64.0.0/10` (overflow `240.0.0.0/5`) and public IPs into `198.18.0.0/15` (overflow `248.0.0.0/6`, `252.0.0.0/7`), plus IPv6 (`fd00::/8`, `2001:db8::/32`, `3fff::/20`), preserving CIDR masks, subnet containment, and cross-device routing. Use `--ip-mode opaque` for token-only `IP_0001` / `NET_0001` replacement.
- **Cross-device consistency:** The same IP, hostname, object, or subnet maps to the same synthetic value across an entire folder.
- **One-way secret stripping:** Passwords, PSKs, hashes, SNMP communities, and PEM blocks become `REDACTED_SECRET_*` and are never stored in the vault by default.
- **Neutral filenames:** Outputs are written as `FILE_0001.<ext>` by default so customer/site names never leak via filenames, then restored to original filenames on `restore` (`--preserve-filenames` to opt out).
- **Fail-closed audit gate:** Every sanitised file is independently audited before anything is written. Any leak aborts the run and writes nothing.
- **AI & restore reports:** `clean` writes `AI_CONTEXT.md` to brief your AI on the synthetic pools and token rules; `restore` writes `RESTORE_REPORT.md` listing secrets to re-insert and new AI-proposed IPs requiring IPAM assignment.

## Quick start

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

Keep **one folder (and one vault) per project**:

```text
projects/
├── acme-dc-migration/
│   ├── .confcloak.vault        # local only (0600) — never upload or commit
│   ├── .confcloak.json         # local only (0600) — auto-loaded by `clean`
│   ├── configs/                # raw configs from devices
│   ├── sanitised/              # safe to upload to AI (AI_CONTEXT.md + FILE_####.*)
│   ├── ai_modified/            # AI-edited sanitised configs
│   └── lab_ready/              # restored configs + RESTORE_REPORT.md
└── contoso-fw-audit/
    ├── .confcloak.vault        # separate vault = zero cross-project correlation
    ├── .confcloak.json
    ├── configs/
    └── sanitised/
```

```bash
uv sync

# 1. Create an encrypted vault + starter .confcloak.json in the project folder
uv run confcloak init --dir ./projects/acme-dc-migration --write-config

# 2. Sanitise configs (auto-loads .confcloak.json from the vault folder)
uv run confcloak clean ./projects/acme-dc-migration/configs \
  --vault ./projects/acme-dc-migration/.confcloak.vault \
  -o ./projects/acme-dc-migration/sanitised

# 3. Restore AI-edited configs (restores original filenames + writes RESTORE_REPORT.md)
uv run confcloak restore ./projects/acme-dc-migration/ai_modified \
  --vault ./projects/acme-dc-migration/.confcloak.vault \
  -o ./projects/acme-dc-migration/lab_ready
```

Passphrases are read from a hidden prompt or `CONFCLOAK_PASSPHRASE` (never a CLI flag).

## Choosing a profile: `balanced` (default) vs. `max-sec`

Both profiles share identical core protection: synthetic IPs, hostnames, secrets, comments, banners, ASNs, VLAN names, custom objects, neutral filenames, and fail-closed leak + unknown-string auditing.

The only differences are these five metadata categories:

| Category | `balanced` (default) | `max-sec` | Leak risk if kept | AI utility lost if redacted |
|---|---|---|---|---|
| **Well-known services** (`HTTPS`, `SSH`, `RDP`, `ALL`) | Kept | `SVC_0001` | ~None (custom services are always redacted) | **High** — AI can't spot `allow ALL`, `Telnet`, or `RDP` |
| **Built-in zones** (`any`, `trust`, `untrust`, `dmz`, `inside`, `outside`, `lan`, `wan`, `local`) | Kept | `ZONE_0001` | ~None (custom zones are always redacted) | **High** — AI loses internet-facing / trust-boundary context |
| **Custom port numbers** (`8443`, `1521`) | Kept | `PORT_0001` | Low–Med (can hint at internal app stack) | **Medium** — AI can't judge custom port risk |
| **VLAN IDs** (`20`, `100`) | Kept | `VLAN_0001` | Low (VLAN *names* are always redacted) | **Low** — deterministic `VLAN_0001` still traces L2/trunks |
| **Interface names** (`Gi1/0/24`, `ae0.20`) | Kept | `IFACE_0001` | Low–Med (reveals hardware layout & subinterface VLANs) | **Low** — deterministic `IFACE_0001` still traces paths |

- **Use `balanced` (default)** for firewall/security posture audits, routing analysis, and migrations where the AI needs to tell `HTTPS` from `ALL` and `untrust` from `dmz`.
- **Use `max-sec`** for untrusted AI platforms or strict compliance engagements where hardware layout, VLAN IDs, ports, and service/zone names must also be hidden. Add `--ip-mode opaque` if you also want zero subnet-size visibility.

### Example: Raw vs. `balanced` vs. `max-sec`

```text
# Raw FortiGate                              # --profile balanced                        # --profile max-sec
set hostname "ACME-MEL-FW01"                 set hostname "HOST_0001"                    set hostname "HOST_0001"
edit "SVC_SAP_PROD"                          edit "SVC_0001"                             edit "SVC_0001"
    set tcp-portrange 8443                       set tcp-portrange 8443                      set tcp-portrange PORT_0001
edit "CORP_FINANCE_NET"                      edit "OBJ_0001"                             edit "OBJ_0001"
    set subnet 10.50.10.0 255.255.255.0          set subnet 100.72.10.0 255.255.255.0        set subnet 100.72.10.0 255.255.255.0
set name "Allow-Finance-SAP"                 set name "POL_0001"                         set name "POL_0001"
set srcintf "port1"                          set srcintf "port1"                         set srcintf "IFACE_0001"
set dstaddr "all"                            set dstaddr "all"                           set dstaddr "OBJ_0002"
set service "HTTPS" "SVC_SAP_PROD"           set service "HTTPS" "SVC_0001"              set service "SVC_0002" "SVC_0001"
set comments "Approved by John - CHG00421"   set comments "DESC_0001"                    set comments "DESC_0001"
```

## Configuration (`.confcloak.json`)

`clean` auto-discovers `.confcloak.json` next to the vault (override with `--config`). Generate a starter file with `uv run confcloak config init -o .confcloak.json --profile balanced`.

Only fields you want to customise need to be set — everything else inherits from `profile`:

```json
{
  "profile": "balanced",
  "force_redact_patterns": ["ACME", "MEL01", "CHG\\d+"],
  "allowlist_words": []
}
```

| Field | Type | Default (`balanced` / `max-sec`) | Purpose |
|---|---|---|---|
| `profile` | `"balanced" \| "max-sec"` | `"balanced"` | Base preset; explicit JSON fields override it. |
| `ip_mode` | `"topology" \| "opaque"` | `"topology"` | Synthetic subnets vs. `IP_0001` / `NET_0001` tokens. |
| `preserve_well_known_services` | `bool` | `true` / `false` | Keep `HTTPS`, `SSH`, `DNS`, `PING`, `ALL` (custom services always redacted). |
| `redact_custom_ports` | `bool` | `false` / `true` | Replace custom port ranges with `PORT_0001`. |
| `redact_vlan_ids` | `bool` | `false` / `true` | Replace numeric VLAN IDs with `VLAN_0001` (VLAN names always redacted). |
| `redact_interface_names` | `bool` | `false` / `true` | Replace interface names (`port1`, `Gi0/1`) with `IFACE_0001`. |
| `redact_comments`, `redact_banners`, `redact_asns`, `redact_vlans` | `bool` | `true` | Core redaction toggles. |
| `strict_audit` | `bool` | `true` | Refuse to write output if the Leak Audit Gate fails. |
| `fail_on_unknown_strings` | `bool` | `true` | Fail the audit gate on unrecognised quoted strings (vs. warning). |
| `store_secrets_in_vault` | `bool` | `false` | Keep `false` so secrets are one-way stripped and never saved in the vault. |
| `force_redact_patterns` | `list[str]` | `[]` | Regexes (company, site, ticket IDs) that **must** be redacted or audit fails. |
| `allowlist_words` | `list[str]` | `[]` | Safe terms exempted from unknown-string findings. |
| `synthetic_*_pools` | `list[str]` | ~238M IPv4 + IPv6 | Override IPv4/IPv6 private & public synthetic pools (`synthetic_private_pools`, `synthetic_public_pools`, `synthetic_ipv6_private_pools`, `synthetic_ipv6_public_pools`). |

## Supported vendors (20)

Mixed-vendor folders work out of the box: ConfCloak **auto-detects the vendor of each individual file** (`--vendor auto`) and converts all of them together with shared cross-device IP/token mappings. Use `--vendor <name>` to force a specific parser, or run `uv run confcloak vendors` to list all parser engines.

- **Firewalls:** `fortigate`, `paloalto`, `checkpoint`, `cisco_asa`, `sonicwall`, `sophos`, `watchguard`
- **Routers & Switches:** `cisco_ios`, `cisco_nxos`, `arista`, `juniper`, `huawei`, `h3c_comware`, `nokia_sros`, `vyos_edgeos`, `aruba`, `dell_os10`, `extreme`, `mikrotik`
- **ADC / Load Balancers:** `f5` (plus generic XML and text fallbacks)

## CLI reference

```bash
# Initialise vault (and optional .confcloak.json)
uv run confcloak init --dir ./case-123 --profile balanced --write-config

# Sanitise a file or directory (writes AI_CONTEXT.md unless --no-ai-context)
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault -o ./sanitised --report ./audit.json
uv run confcloak clean ./configs --vault ./case-123/.confcloak.vault --profile max-sec --ip-mode opaque

# Standalone audit (pass --vault when auditing topology-mode sanitised output)
uv run confcloak audit ./sanitised --vault ./case-123/.confcloak.vault --report ./audit.json

# Restore reversible placeholders & original filenames (writes RESTORE_REPORT.md unless --no-report)
uv run confcloak restore ./ai_modified --vault ./case-123/.confcloak.vault -o ./lab_ready

# Inspect vault, look up a token/synthetic IP, or rotate passphrase
uv run confcloak vault info --vault ./case-123/.confcloak.vault
uv run confcloak vault lookup HOST_0001 --vault ./case-123/.confcloak.vault
uv run confcloak vault rotate-passphrase --vault ./case-123/.confcloak.vault
```

**IPAM safety on `restore`:** Only exact mapped synthetic IPs and placeholders are translated back. Brand-new IPs proposed by AI (e.g., RFC 5737 `192.0.2.0/24` or unmapped synthetic IPs) are **intentionally left untranslated** and listed in `RESTORE_REPORT.md` alongside `REDACTED_SECRET_*` items and any unknown/hallucinated tokens.

## Troubleshooting

- **`Error: Vault not found`** — Initialise a vault for the project first (`uv run confcloak init --dir ./projects/<name> --write-config`) or pass `--vault <path-to-vault>`.
- **`Audit failed; sanitised output was NOT written.`** — The fail-closed audit gate blocked a potential leak. Inspect the table output (or save details with `--report ./audit.json`), then add safe vendor terms to `allowlist_words` or organisation-specific patterns to `force_redact_patterns` in `.confcloak.json`.
- **Vendor auto-detection picked the wrong parser** — Run `uv run confcloak vendors` to see all 20 supported parsers, then pass `--vendor <name>` explicitly.
- **Restored config still contains `REDACTED_SECRET_*` or synthetic IPs** — This is intentional. Open `RESTORE_REPORT.md` in the output folder for exact line numbers of stripped secrets to re-insert and any brand-new AI-proposed IPs requiring IPAM assignment.

## Licence

[GNU General Public License v3.0 or later (GPL-3.0-or-later)](LICENSE).
