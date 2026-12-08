---
name: pqc-audit
description: >-
  Scans a codebase or path for quantum-vulnerable cryptography (RSA, ECDH,
  ECDSA, Ed25519, DH, AES-128, 3DES, MD5, SHA-1, pre-FIPS Kyber/Dilithium
  drafts, legacy TLS/SSH/JWT), checks architectural byte-size limits, and
  generates a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) and
  prioritized NIST IR 8547 / CNSA 2.0 migration plan. Also triggered by the
  /pqc-audit slash command. Don't use for modifying application crypto code
  (use pqc-migrate) or editing Nginx/SSH/PKI configs (use pqc-harden).
license: MIT
metadata:
  author: lordekim
  version: "1.1.0"
---

# `/pqc-audit` — Cryptographic Discovery & CycloneDX 1.6 CBOM Audit

Run a read-only Post-Quantum Cryptography (PQC) inventory on the user's target path (defaulting to the current workspace root if no path argument was passed after `/pqc-audit`).

## Execution Steps

### 1. Run the Bundled CBOM Scanner (Black-Box Execution)

Do not read the full scanner source code unless debugging it. Run [scripts/pqc_audit.py](./scripts/pqc_audit.py) directly:

```bash
python <this_skill_dir>/scripts/pqc_audit.py <target_path> \
  --cbom pqc-cbom.cdx.json \
  --report pqc-migration-report.md
```

*(If the user requested a read-only terminal check without writing report files, omit `--cbom` and `--report` or pass `--json`.)*

### 2. Contextualize Findings & Filter False Alarms

Inspect flagged locations in context before reporting:
- Separate **active production code** from test fixtures, mocks, or legacy read-only verification parsers.
- Group confirmed risks by threat urgency:
  1. **P0 — Harvest Now, Decrypt Later (HNDL)**: Key exchange (`TLS < 1.3`, standalone `X25519`/`ECDH`/`DH`), asymmetric encryption (`RSA-OAEP`, `PKCS1v15`, `ECIES`, `NaCl box`), and weak symmetric ciphers (`AES-128`, `3DES`, `RC4`). Adversaries recording ciphertext today can decrypt it once CRQCs run Shor's algorithm.
  2. **P0 — Wire-Incompatible Draft PQC**: Pre-standardization `Kyber512/768/1024` or `Dilithium2/3/5` identifiers that do not interoperate with finalized FIPS 203 (`ML-KEM`) and FIPS 204 (`ML-DSA`).
  3. **P1 — Long-Lived Trust Anchors & Broken Digests**: Root CAs, firmware signing keys valid past **Dec 31, 2030** (NIST IR 8547 deprecation deadline), and classically broken hashes (`MD5`, `SHA-1`).
  4. **P2 — Ephemeral Authentication & Tokens**: `JWT`/`JOSE` (`RS256`, `ES256`, `EdDSA`), short-lived leaf certificates, and webhook signatures.

### 3. Check Architectural Size Constraints

Consult [references/nist-standards-and-sizing.md](./references/nist-standards-and-sizing.md) whenever findings touch databases, cookies, HTTP headers, or UDP/QUIC packets:
- **Database Columns**: Flag `VARCHAR(255)` / `VARCHAR(512)` key or signature columns (`ML-KEM-768` public keys are **1,184 B**; `ML-DSA-65` signatures are **3,309 B**).
- **4 KB Browser Cookie Ceiling**: Flag stateless JWT cookies (`ML-DSA-65` JWS tokens exceed **4.7 KB** Base64url and are silently dropped by browsers).
- **Direct RSA Encryption Assumptions**: Flag `RSA.encrypt(pub, data)` callers that assume variable-length public-key encryption instead of a KEM-DEM envelope.

### 4. Hand Back Next Slash Commands

Present a concise executive summary linking the generated `pqc-cbom.cdx.json` and `pqc-migration-report.md`, then recommend the appropriate next command:
- Recommend **`/pqc-migrate`** to refactor application encryption and signature code.
- Recommend **`/pqc-harden`** to upgrade TLS 1.3, Nginx/Envoy/Caddy, OpenSSH, JWT/JWKS, and PKI configs.
