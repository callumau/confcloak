# Security Architecture & Threat Model

ConfCloak's security controls, design trade-offs, and operational checklist for enterprise teams using external AI tools on network configurations.

## 1. Security controls

### Local encrypted vault (`.confcloak.vault`)
- **Key derivation:** Argon2id (`256 MiB` memory, `t=4`, `p=4`, 32-byte random salt) deriving a 256-bit key. Header KDF params are bounded on create/open (`8–512 MiB`, `t=1..6`, `p=1..8`) and vault reads are capped at 50 MiB to prevent resource-exhaustion DoS.
- **Authenticated encryption:** AES-256-GCM with a fresh 96-bit random nonce per save. The full JSON header (version, KDF params, salt, nonce) is bound as AEAD associated data (AAD).
- **Per-object salting & unlinkability:** Each vault generates a 256-bit random `vault_secret`. Internal keys use domain-separated `HMAC-SHA3-256(vault_secret, category || "\0" || value)`, while emitted tokens (`HOST_0001`, `OBJ_0001`) are sequential opaque IDs — never hashes of real values.
- **One-way secrets:** Passwords, PSKs, hashes, SNMP communities, API/Bearer/Basic tokens, URL credentials, and PEM blocks become `REDACTED_SECRET_NNNN` and are not stored in the vault by default (`store_secrets_in_vault: false`).
- **Filesystem hygiene:** Atomic writes with `0600` permissions, parent-symlink rejection, and path-aliasing guards so outputs/reports cannot overwrite the vault or inputs. The vault is saved before sanitized files are written.
- **No passphrase CLI flag:** Passphrases come only from a hidden prompt or `CONFCLOAK_PASSPHRASE` (`CONFCLOAK_NEW_PASSPHRASE` for rotation) to avoid shell history and process-list leaks.

### Sanitization & fail-closed audit gate
- **20 vendor grammars + neutral filenames:** Redacts hostnames, objects, policies, zones, VRFs/VDOMs, VLANs, ASNs, descriptions, comments, banners, XML elements/CDATA, and credentials. Sanitized files are written as `FILE_0001.<ext>` by default so customer/site names never leak via filenames or `AI_CONTEXT.md` (restored automatically on `restore`).
- **Independent audit gate (`--strict`, default):** Runs over all sanitized output before anything is written. Blocks export on unredacted IPs, MACs, emails, FQDNs, PEM blocks, secret lines/XML secret tags, URL credentials, `Authorization` headers, high-entropy tokens, `force_redact_patterns`, unbalanced quotes, unknown quoted strings, and (when `redact_interface_names` is enabled) unredacted interface names. Audit JSON reports redact matched values from both `message` and `snippet`.

### IPAM-safe restoration (`confcloak restore`)
- Translates only exact mapped synthetic IPs/CIDRs and reversible placeholders in a single non-rescanning pass.
- Leaves `REDACTED_SECRET_*` tokens untouched.
- Leaves brand-new or unmapped AI-proposed IPs (e.g., RFC 5737 `192.0.2.0/24`) untouched and lists them in `RESTORE_REPORT.md` for manual IPAM verification.

### Supply chain & CI
- 4 direct runtime dependencies (`cryptography`, `argon2-cffi`, `typer`, `rich`), all SHA-256 hash-pinned in `uv.lock` and `requirements.lock` with pinned build backend `hatchling==1.27.0`.
- GitHub Actions CI pins third-party actions to full 40-character commit SHAs with `permissions: contents: read`, `persist-credentials: false`, and `uv sync --frozen --dev`.

## 2. Residual risks & trade-offs

1. **Topology vs. opaque IP mode:** `topology` mode (default) intentionally preserves CIDR prefix lengths, subnet containment, host offsets, and cross-device routing so AI can analyze policies and routes. Use `--ip-mode opaque` for zero subnet-size or topology visibility.
2. **Per-vault correlation:** Reusing one vault across unrelated projects produces identical tokens across batches. Use **one vault per engagement**.
3. **Free-text org/site names:** Populate `force_redact_patterns` in `.confcloak.json` with your company name, customer names, site codes, and ticket prefixes (e.g., `["ACME", "MEL01", "CHG\\d+"]`) as a defense-in-depth guarantee.
4. **Local-only artifacts:** `.confcloak.vault`, `RESTORE_REPORT.md`, and `audit.json` are local-only (`0600`). Never upload them to an AI or commit them to git.
5. **Lab validation required:** `restore` is a deterministic text mapper, not a vendor compiler. Complete `RESTORE_REPORT.md` and validate in a lab before production deployment.
6. **Unquoted identifiers and embedded scripts:** Regex/grammar auditing cannot guarantee 100% detection of unquoted internal identifiers or arbitrary embedded scripts (iRules, EEM applets, RouterOS scripts). Review such sections manually and use `force_redact_patterns` for known naming schemes.
7. **Security posture disclosure:** Topology-preserving and `balanced`-profile configs intentionally keep operational structure and may still expose security posture, misconfigurations, and structural fingerprints even when identifiers are redacted.
8. **Defense-in-depth for regulated workloads:** For regulated enterprise workloads, use ConfCloak as defense-in-depth alongside a private or enterprise Zero-Data-Retention (ZDR) AI endpoint. Do not treat ConfCloak as a standalone security boundary when sending data to untrusted consumer AI platforms.

## 3. High-security operational checklist

- [ ] Store the vault passphrase in your team password manager (never in shell history or git).
- [ ] Create a fresh vault per engagement (`confcloak init --profile max-sec --write-config`).
- [ ] Add organization, customer, and site identifiers to `force_redact_patterns` in `.confcloak.json`.
- [ ] Run `confcloak clean` with `--strict` (default) and upload **only** `./sanitized/` (`AI_CONTEXT.md` + `FILE_####.*`).
- [ ] After `confcloak restore`, complete every item in `RESTORE_REPORT.md`, test in a lab, and deploy via change control.
