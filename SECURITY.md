# Security Architecture, Threat Model & Operational Guide

This document describes ConfCloak's security guarantees, known design trade-offs, and recommended operational practices for high-security enterprise teams using external AI tools on network configurations.

---

## 1. Security Controls

### Local Encrypted Vault (`.confcloak.vault`)
- **Key Derivation:** Argon2id (`memory_cost=256 MiB`, `time_cost=4`, `parallelism=4`, 32-byte random salt) deriving a 256-bit key. Header KDF parameters are strictly bounded on both create and open (`8 MiB–512 MiB`, `t=1..6`, `p=1..8`) to prevent resource-exhaustion DoS, and vault file reads are capped at 50 MiB.
- **Authenticated Encryption:** AES-256-GCM with a fresh 96-bit random nonce on every save. The entire vault header (version, KDF parameters, salt, nonce) is authenticated as Associated Data (AAD).
- **Per-Object Salting & Unlinkability:** Each vault generates an independent 256-bit random `vault_secret`. Lookup keys use domain-separated `HMAC-SHA3-256(vault_secret, category || "\0" || value)`, while emitted placeholders (`HOST_0001`, `OBJ_0001`, etc.) are sequential opaque IDs—never hashes of real values.
- **One-Way Secret Stripping:** Passwords, PSKs, hashes, SNMP communities, API/Bearer/Basic tokens, URL credentials, and PEM blocks are replaced with `REDACTED_SECRET_NNNN` and **never stored in plaintext** inside the vault by default (`store_secrets_in_vault: false`).
- **Filesystem Hygiene:** Atomic temp-file writes with `0600` permissions, parent-directory symlink rejection, and path-aliasing guards (preventing `--output` / `--report` / `AI_CONTEXT.md` from overwriting the vault, inputs, or each other). The vault is saved **before** sanitized outputs are written.

### Sanitization & Fail-Closed Leak Audit Gate
- **20 Vendor Grammars + Neutral Filenames:** Structural parsers redact hostnames, objects, policies, zones, VRFs/VDOMs, VLANs, ASNs, descriptions, comments (`!`, `#`, `//`, `/* */`), banners, XML elements/CDATA, and credentials across all 20 supported vendors. By default, sanitized files are written under neutral names (`FILE_0001.<ext>`) so customer/site/device names never leak via filenames or `AI_CONTEXT.md` (original filenames are restored automatically on `confcloak restore`).
- **Independent Audit Gate (`--strict`, default):** Runs independently over all sanitized output before any files are written. Blocks export on unredacted IPv4/IPv6, MACs, emails, FQDNs, PEM blocks, secret lines/XML secret tags, URL credentials, `Authorization: Basic/Bearer` headers, hex/base64 high-entropy tokens, `force_redact_patterns`, unbalanced quotes, unknown quoted strings, and (in `max-sec`) unredacted physical interface names. Audit JSON reports redact matched values from both `message` and `snippet`.

### IPAM-Safe Restoration (`confcloak restore`)
- Only exact mapped synthetic IPs/CIDRs and reversible placeholders are translated back, in a single non-rescanning pass.
- `REDACTED_SECRET_*` tokens are never restored automatically.
- Brand-new or unmapped IPs proposed by AI (e.g., RFC 5737 `192.0.2.0/24` or unmapped synthetic IPs) are **intentionally left untranslated** and listed in `RESTORE_REPORT.md` for manual IPAM verification.

### Supply Chain & CI Hardening
- Minimal runtime dependency footprint (4 direct dependencies: `cryptography`, `argon2-cffi`, `typer`, `rich`).
- All direct and transitive dependencies are SHA-256 hash-pinned in `uv.lock` and `requirements.lock`; build backend `hatchling==1.27.0` is pinned.
- GitHub Actions CI pins third-party actions to full 40-character commit SHAs, runs with `permissions: contents: read`, `persist-credentials: false`, and `uv sync --frozen --dev`.

---

## 2. Residual Risks & Design Trade-Offs

Even with fail-closed sanitization, teams in high-security environments should understand these inherent trade-offs:

1. **Topology vs. Opaque IP Mode:** `topology` mode (default) intentionally preserves CIDR prefix lengths, parent/child subnet containment, host offsets, and cross-device routing relationships so AI can accurately analyze policies and routes. If you want zero subnet-size or topology visibility, use `--ip-mode opaque`.
2. **Per-Vault Correlation:** Reusing one `.confcloak.vault` across unrelated projects produces identical placeholders/synthetic IPs across batches. Use **one vault per engagement/case**.
3. **Organization & Project Names in Free Text:** Always populate `force_redact_patterns` in `.confcloak.json` with your company name, customer names, site codes, and ticket prefixes (e.g., `["ACME", "MEL01", "CHG\\d+"]`) as a defense-in-depth guarantee.
4. **Local Sensitive Artifacts:** `.confcloak.vault`, `RESTORE_REPORT.md`, and `audit.json` are **local-only** files (`0600`). Never upload them to an AI or commit them to a repository.
5. **Lab Validation Required:** `confcloak restore` is a deterministic text mapper, not a vendor config compiler. Always tick off `RESTORE_REPORT.md` (secrets + new IPAM ranges) and validate restored configs in a lab before production deployment.

---

## 3. High-Security Operational Checklist

- [ ] Store the vault passphrase in your team password manager (never pass it in shell history or scripts committed to git).
- [ ] Create a fresh `.confcloak.vault` per engagement (`confcloak init --profile max-sec --write-config`).
- [ ] Add your organization, customer, and site identifiers to `force_redact_patterns` in `.confcloak.json`.
- [ ] Run `confcloak clean` with `--strict` (default) and feed **only** `./sanitized/` (`AI_CONTEXT.md` + `FILE_####.*`) to the AI.
- [ ] After `confcloak restore`, review every item in `RESTORE_REPORT.md`, test in a lab, and deploy via change control.
