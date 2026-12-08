---
name: pqc-migrate
description: >-
  Refactors application cryptography from quantum-vulnerable primitives (RSA,
  ECDH, X25519, ECDSA, Ed25519, AES-128, 3DES, MD5, SHA-1, pre-FIPS
  Kyber/Dilithium) to NIST FIPS 203 ML-KEM hybrid KEM-DEM envelopes, FIPS 204
  ML-DSA / FIPS 205 SLH-DSA composite signatures, AES-256-GCM, and SHA-384/SHA3
  with zero-downtime dual-read wire versioning. Also triggered by the
  /pqc-migrate slash command. Don't use for read-only CBOM discovery (use
  pqc-audit) or server/proxy/SSH config hardening (use pqc-harden).
license: MIT
metadata:
  author: lordekim
  version: "1.1.0"
---

# `/pqc-migrate` — Application Code Migration to Post-Quantum Cryptography

Refactor quantum-vulnerable cryptography in the target file, module, or workspace (apply to any path or target profile specified after `/pqc-migrate`; default to **NIST Category 3 Hybrid Mode** unless the user requests pure PQC / **CNSA 2.0 Category 5**).

## Mandatory Cryptographic Invariants

1. **Never Treat `ML-KEM` as `RSA.encrypt()`**: `ML-KEM` (FIPS 203) is strictly a Key Encapsulation Mechanism outputting `(32-byte shared_secret, ciphertext)`. Always refactor `RSA-OAEP`, `PKCS1v15`, `ECIES`, and `NaCl box` to **Hybrid KEM-DEM Envelope Encryption** (`X25519 + ML-KEM-768` -> `HKDF-SHA-384` -> `AES-256-GCM`).
2. **Bind Transcripts in Hybrid KEMs**: Concatenate `ss_mlkem || ss_ecdh` and bind `eph_pk || recipient_x25519_pk || ct_mlkem` in the `HKDF-SHA-384` `info` parameter. Never XOR raw shared secrets without KDF transcript binding.
3. **Enforce Strict Logical `AND` on Hybrid Signatures**: Composite signature verifiers (`ML-DSA-65 + Ed25519` or `ECDSA-P256`) **must require BOTH** signatures to pass (`valid_classical and valid_pqc`) over a domain-separated message prefix. Never use `OR` logic.
4. **Upgrade Grover-Halved Symmetric & Hash Calls**: Upgrade `AES-128` / `CBC` / `3DES` to **`AES-256-GCM`** (or `ChaCha20-Poly1305` with 256-bit keys), `MD5` / `SHA-1` to **`SHA-384`** / **`SHA3-256`**, and ensure all KDF outputs (`HKDF-SHA-384`, `Argon2id`) derive **32-byte (256-bit)** keys.
5. **Never Use Stateful Hash Signatures (`LMS`/`XMSS`) in Stateless Apps**: Use stateless `ML-DSA` (FIPS 204) or `SLH-DSA` (FIPS 205). Container snapshots or state-index reuse in `LMS`/`XMSS` catastrophically leaks the private key.

## Migration Procedure

### 1. Load Only Required References

- Read [references/hybrid-construction-patterns.md](./references/hybrid-construction-patterns.md) for the canonical `PQv1` Hybrid KEM-DEM binary envelope, `PSv1` / JSON composite signature framing, and DB rolling-migration patterns.
- Read [references/language-ecosystems.md](./references/language-ecosystems.md) for verified production packages and API signatures in the project's language:
  - **Python**: `pyca/cryptography` (`mlkem`, `mldsa` on OpenSSL 3.5+) or `liboqs-python` — see [examples/python_hybrid_envelope.py](./examples/python_hybrid_envelope.py)
  - **TypeScript / Node.js**: `@noble/post-quantum` + `@noble/curves` — see [examples/typescript_noble_pqc.ts](./examples/typescript_noble_pqc.ts)
  - **Go**: Go 1.24+ stdlib `crypto/mlkem` + `crypto/ecdh` + Cloudflare `circl/sign/mldsa` — see [examples/go_mlkem_hybrid.go](./examples/go_mlkem_hybrid.go)
  - **Rust**: RustCrypto `ml-kem` & `ml-dsa` crates, `rustls` (`aws-lc-rs`)
  - **Java / Kotlin**: JDK 24+ native `javax.crypto.KEM` (JEP 496) & `ML-DSA` (JEP 497), or Bouncy Castle `1.79+`
  - **C# / .NET**: .NET 10 `System.Security.Cryptography.MLKem` & `MLDsa`, or `BouncyCastle.Cryptography`
  - **C / C++**: OpenSSL 3.5+ `EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768")`, `AWS-LC`, `BoringSSL`, `liboqs`

### 2. Preserve Zero-Downtime Backward Compatibility

- Prefix new ciphertexts and signature blobs with explicit version headers (`PQv1` / `PSv1` or `alg`/`kid` metadata).
- Keep a **dual-read window** in `decrypt()` and `verify()` so existing `v1` payloads continue working while all new writes emit `v2` quantum-safe envelopes. Mark any retained legacy read-only fallback lines with `# portquantum: ignore` and a sunset date comment.
- Check database schemas and HTTP header/cookie limits before widening keys or signatures (`ML-DSA-65` signatures are 3,309 bytes raw / 4,412 chars Base64url).

### 3. Add Unit Tests & Hand Off to `/pqc-verify`

Write round-trip tests and negative tamper tests (1-bit flip in classical half fails; 1-bit flip in PQC half fails), then run them or recommend **`/pqc-verify`** for the full regression gate.
