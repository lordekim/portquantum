---
name: portquantum
description: >-
  Audits, plans, and migrates software projects from quantum-vulnerable classical
  cryptography (RSA, ECDSA, EdDSA, ECDH, DH, DSA, weak symmetric/hash primitives)
  to NIST-standardized Post-Quantum Cryptography (PQC) and hybrid quantum-safe
  constructions (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, FIPS 206
  FN-DSA, X25519MLKEM768, AES-256-GCM, SHA-384/SHA3). Generates CycloneDX 1.6
  Cryptographic Bills of Materials (CBOM) and upgrades application code, TLS,
  SSH, JWT/JOSE, and PKI configs. Use whenever the user asks to make a project
  post-quantum, quantum-safe, quantum-resistant, PQC-compliant (NIST IR 8547 /
  CNSA 2.0), replace RSA/ECC encryption or signatures, or audit cryptographic
  vulnerabilities against quantum attacks.
license: MIT
metadata:
  author: lordekim
  version: "1.0.0"
  standards: "FIPS-203, FIPS-204, FIPS-205, FIPS-206, NIST-IR-8547, CNSA-2.0, CycloneDX-CBOM-1.6"
---

# PortQuantum: Post-Quantum Cryptography (PQC) Migration Skill

Follow this operational workflow to safely inventory, architect, migrate, and verify any codebase transitioning from classical cryptography to quantum-resistant standards.

## Core Threat Model & Golden Rules

1. **Shor's Algorithm Breaks All Classical Asymmetric Crypto**: RSA, Diffie-Hellman (DH/FFDHE), ECDH (`X25519`, `P-256`, `P-384`, `secp256k1`), ECDSA, EdDSA (`Ed25519`, `Ed448`), and DSA are completely broken by Cryptographically Relevant Quantum Computers (CRQCs). Increasing classical key sizes (e.g., RSA-4096) **does not** provide quantum resistance.
2. **Grover's Algorithm Halves Symmetric & Hash Security Margins**: Symmetric ciphers and hashes remain quantum-safe when sized properly. Upgrade `AES-128` to **`AES-256-GCM`** (or `ChaCha20-Poly1305` / `XChaCha20-Poly1305` with 256-bit keys) and eliminate broken/weak digests (`MD5`, `SHA-1`) in favor of **`SHA-384`**, **`SHA-512`**, **`SHA3-256`**, or **`SHA3-384`** (`SHA-256` remains acceptable for general NIST Cat 1-3 integrity, while CNSA 2.0 mandates `SHA-384+`).
3. **Prioritize "Harvest Now, Decrypt Later" (HNDL)**: Adversaries record encrypted traffic and backups today to decrypt once CRQCs arrive. **Key exchange, transport encryption (TLS/SSH/VPN), and long-lived encrypted data at rest must be migrated first.** Digital signatures (authentication) cannot be retroactively forged on past sessions, except for long-lived root CAs, immutable bootloaders, and archival document signatures.
4. **Default to Hybrid Mode Unless Pure PQC Is Mandated**: Per **NIST IR 8547** (finalized Oct 2026; 2030 deprecation, 2035 disallowance of legacy public-key crypto), combine battle-tested classical primitives with NIST PQC primitives (e.g., `X25519MLKEM768` for key exchange; `ML-DSA-65 + Ed25519` dual verification for signatures) unless targeting strict **NSA CNSA 2.0** pure-PQC profiles (`ML-KEM-1024`, `ML-DSA-87`).
5. **Never Roll Custom Crypto Combiners or Drop-In `encrypt()` Hacks**: `ML-KEM` is a **Key Encapsulation Mechanism (KEM)**, not an RSA-style variable-length public-key cipher. Always pair KEMs with an authenticated Data Encapsulation Mechanism (`HKDF-SHA-384` + `AES-256-GCM`).

---

## Step-by-Step Migration Workflow

### Phase 1: Cryptographic Discovery & CBOM Inventory

Before modifying any code, run the bundled zero-dependency scanner [scripts/pqc_audit.py](./scripts/pqc_audit.py) against the target workspace to build an accurate Cryptographic Bill of Materials (CBOM):

```bash
python <skill_dir>/scripts/pqc_audit.py <target_project_path> \
  --cbom pqc-cbom.cdx.json \
  --report pqc-migration-report.md
```

Inspect every finding in context:
- Separate **active production paths** from test fixtures, vendor lockfiles, or legacy read-only compatibility parsers.
- Classify each finding into one of five buckets:
  1. **Transport & Session Key Exchange** (TLS, gRPC, WebSockets, SSH, WireGuard/IPsec) -> *P0 HNDL Priority*
  2. **Asymmetric Data/Envelope Encryption** (`RSA-OAEP`, `RSA-PKCS1v15`, `ECIES`, `NaCl box`, `age`, `PGP`) -> *P0 HNDL Priority*
  3. **Symmetric Encryption, KDFs & Hashing** (`AES-128`, `CBC` without MAC, `3DES`, `RC4`, `MD5`, `SHA-1`, low-entropy KDFs) -> *P1 Data Protection*
  4. **Digital Signatures, Tokens & Identity** (`JWT`/`JOSE` `RS256`/`ES256`/`EdDSA`, webhook signing, API request signing, OAuth/OIDC) -> *P2 Auth & Agility*
  5. **PKI, X.509 Certificates, Code Signing & Firmware Trust Anchors** -> *P1 if long-lived (>2030 expiry), else P2*

### Phase 2: Architectural Impact & Size Budget Assessment

PQC keys, ciphertexts, and signatures are **10x to 60x larger** than RSA/ECC equivalents. Before writing migration code, consult [references/nist-standards-and-sizing.md](./references/nist-standards-and-sizing.md) and check the codebase for these breaking constraints:

| Constraint | Classical Baseline | PQC Reality (`ML-KEM-768` / `ML-DSA-65`) | Required Remediation |
| :--- | :--- | :--- | :--- |
| **Database Columns** | `VARCHAR(128)` - `VARCHAR(512)` | Public keys 1.2–2.0 KB; Signatures 3.3 KB (~4.4 KB Base64) | Migrate columns to `BYTEA` / `BLOB` or `TEXT` |
| **HTTP Cookies & Headers** | `ES256` JWT ~200–400 B | `ML-DSA-65` JWT >4.6 KB (exceeds browser 4 KB cookie cap & 8 KB Nginx header limits) | Use opaque session IDs in cookies, move JWTs to `Authorization` headers with raised proxy buffers, or consider `FN-DSA-512` where appropriate |
| **TLS / QUIC / UDP Packets** | 32 B `X25519` share fits 1 packet | `X25519MLKEM768` ClientHello ~1.2 KB + PQC cert chain ~10–15 KB | Ensure TCP/QUIC multi-packet handshake fragmentation works; check middleboxes for single-packet ClientHello assumptions |
| **RSA Direct Encryption** | `RSA_OAEP.encrypt(pub, payload)` | `ML-KEM` only outputs a random 32-byte shared secret + 1,088-byte ciphertext | Refactor to **KEM-DEM Envelope Encryption** (`ML-KEM` -> `HKDF-SHA-384` -> `AES-256-GCM`) |
| **Embedded / Stack Buffers** | 64-byte stack arrays | 2.4–4.0 KB private keys & large polynomial scratch buffers | Allocate large key/signature structs safely or adjust thread stack limits |

### Phase 3: Algorithm Replacement Mapping

Select replacements using the target security profile (default: **NIST Category 3 / Hybrid**; high-security / federal: **CNSA 2.0 / Category 5**):

| Legacy Primitive | Default Quantum-Safe Target (Cat 3 Hybrid) | Strict Pure-PQC / CNSA 2.0 Target (Cat 5) | Standard |
| :--- | :--- | :--- | :--- |
| **TLS 1.3 ECDHE** (`X25519`, `P-256`) | `X25519MLKEM768` (or `SecP256r1MLKEM768`) | `ML-KEM-1024` (or `SecP384r1MLKEM1024`) | FIPS 203 / IETF Hybrid KEM |
| **SSH Key Exchange** (`curve25519-sha256`) | `mlkem768x25519-sha256` (OpenSSH 9.9/10.0+) | `mlkem1024-sha384` / `mlkem768x25519-sha256` | FIPS 203 / OpenSSH |
| **RSA-OAEP / ECIES / NaCl Box** | Hybrid `X25519 + ML-KEM-768` + `HKDF-SHA-384` + `AES-256-GCM` | `ML-KEM-1024` + `HKDF-SHA-384` + `AES-256-GCM` | FIPS 203 + RFC 5869 |
| **ECDSA / Ed25519 / RSA-PSS Signatures** | Composite/Dual `ML-DSA-65 + Ed25519` (or `ECDSA-P256`) | `ML-DSA-87` | FIPS 204 |
| **Root CA / Firmware / Archival Signatures** | `SLH-DSA-SHA2-192s` (or `ML-DSA-87 + ECDSA-P384`) | `SLH-DSA-SHA2-256s` or `LMS`/`XMSS` (hardware-stateful only) | FIPS 205 / SP 800-208 |
| **Bandwidth-Constrained Signatures** | `ML-DSA-44` (2,420 B) or `FN-DSA-512` (~666 B, requires FPU safety) | `ML-DSA-87` | FIPS 204 / FIPS 206 |
| **AES-128 / 3DES / RC4 / AES-CBC** | `AES-256-GCM` or `ChaCha20-Poly1305` (256-bit key) | `AES-256-GCM` | FIPS 197 / SP 800-38D |
| **MD5 / SHA-1 / SHA-224 / Weak HMAC** | `SHA-384`, `SHA-512`, or `SHA3-256` (`HMAC-SHA-384`) | `SHA-384` or `SHA-512` | FIPS 180-4 / FIPS 202 |

### Phase 4: Safe Implementation & Cryptographic Agility

Load **only** the reference documents needed for the target project's stack:

1. **Cryptographic Combiners & Envelope Formats**: Read [references/hybrid-construction-patterns.md](./references/hybrid-construction-patterns.md) whenever implementing hybrid KEM-DEM encryption, dual signatures, or versioned wire envelopes.
   - **Critical Invariant (KEM)**: Bind **both** shared secrets and relevant public keys/ciphertexts inside a domain-separated KDF (`HKDF-SHA-384` or `SHA3-256` / `KMAC256`). Never simply XOR raw shared secrets without KDF transcript binding.
   - **Critical Invariant (Signatures)**: A hybrid verifier **must require BOTH** the classical signature AND the PQC signature to pass (`valid_classical and valid_pqc`). Accepting either one ("OR" logic) allows trivial quantum forgery of the classical half.
2. **Language & Library Migration Code**: Read [references/language-ecosystems.md](./references/language-ecosystems.md) for verified production APIs and before/after code across:
   - **Python** (`pyca/cryptography` `mlkem`/`mldsa` on OpenSSL 3.5+, `liboqs-python`)
   - **TypeScript / JavaScript / Node.js** (`@noble/post-quantum`, Node OpenSSL 3.5+ TLS)
   - **Go** (stdlib `crypto/mlkem`, `crypto/tls` `X25519MLKEM768`, Cloudflare `circl/sign/mldsa`)
   - **Rust** (`rustls` + `aws-lc-rs`, RustCrypto `ml-kem` & `ml-dsa` crates)
   - **Java / Kotlin** (JDK 24+ `KEM` JEP 496 & `ML-DSA` JEP 497, Bouncy Castle `1.79+`)
   - **C# / .NET** (.NET 10 `System.Security.Cryptography.MLKem` / `MLDsa` / `SlhDsa`, `BouncyCastle.Cryptography`)
   - **C / C++** (`OpenSSL 3.5+` `EVP_PKEY` ML-KEM/ML-DSA, `AWS-LC`, `BoringSSL`, `liboqs`)
   - Working end-to-end templates are also available in [examples/](./examples/).
3. **Protocols & Infrastructure**: Read [references/protocols-and-infrastructure.md](./references/protocols-and-infrastructure.md) when upgrading Nginx, Caddy, Envoy, HAProxy, OpenSSL 3.5+, OpenSSH 9.9/10.0+, JWT/JOSE, X.509 certificates, or VPNs.

#### Zero-Downtime Rollout Strategy (Crypto Agility)
Never break existing persisted ciphertexts or in-flight tokens during a migration:
- **Wire Envelope Versioning**: Prefix all serialized keys, ciphertexts, and signatures with an explicit version/algorithm identifier (e.g., `v2.x25519-mlkem768.aes256gcm` or COSE/JOSE `alg` + `kid` headers).
- **Decrypt / Verify Dual-Read Window**:
  1. Deploy **readers/verifiers** capable of reading both legacy `v1` and PQC/hybrid `v2` payloads (logging metrics whenever `v1` is hit).
  2. Switch **writers/signers** to emit `v2` exclusively; run background re-encryption jobs for long-lived `v1` data at rest (HNDL mitigation).
  3. Remove `v1` verification/decryption paths once telemetry confirms zero `v1` traffic and legacy keys expire.

### Phase 5: Verification & Regression Suite

Do not declare migration complete until every applicable check passes:

1. **Re-run CBOM Audit**:
   ```bash
   python <skill_dir>/scripts/pqc_audit.py <target_project_path> --fail-on high
   ```
   Confirm all unmitigated `CRITICAL`/`HIGH` quantum-vulnerable primitives are resolved or explicitly documented as legacy read-only compatibility paths.
2. **Functional & Negative Security Tests**:
   - **Round-trip test**: Encapsulate -> Decapsulate -> AEAD Decrypt recovers exact plaintext.
   - **ML-KEM Implicit Rejection test**: Flipping 1 bit in the ML-KEM ciphertext must yield a distinct pseudorandom shared secret causing AEAD authentication tag failure (`InvalidTag`), with no timing/padding oracle leakage.
   - **Hybrid Strip / Downgrade test**: Flipping 1 bit in *only* the classical component passes neither KEM decryption nor hybrid signature verification; flipping 1 bit in *only* the PQC component also fails.
   - **Size Boundary test**: Exercise full-size PQC tokens/keys against real DB schemas, HTTP proxies, and serialization layers.
