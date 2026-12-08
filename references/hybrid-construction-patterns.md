# Hybrid Post-Quantum Construction & Agility Patterns

Use these cryptographically sound constructions when migrating application-level asymmetric encryption (`RSA-OAEP`, `ECIES`, `NaCl box`) and digital signatures (`RSA-PSS`, `ECDSA`, `Ed25519`) to hybrid post-quantum designs.

---

## 1. Hybrid KEM-DEM Envelope Encryption (`X25519 + ML-KEM-768 + AES-256-GCM`)

Classical codebases frequently encrypt small secrets or payloads directly with a recipient's public key (`RSA-OAEP` or static `ECIES`). Because `ML-KEM` is strictly a **Key Encapsulation Mechanism (KEM)** that generates a random 32-byte shared secret rather than encrypting arbitrary inputs, migrate all asymmetric encryption to **Hybrid KEM-DEM Envelope Encryption**.

### Security Properties
- **Confidentiality against both Quantum & Classical Attacks**: Remains IND-CCA2 secure if *either* `X25519` holds (against classical flaws in new lattice implementations) *or* `ML-KEM-768` holds (against a quantum adversary running Shor's algorithm).
- **Ciphertext & Public-Key Transcript Binding**: Binding ephemeral ciphertexts and public keys into the KDF prevents multi-target and malleability/re-binding attacks across components.

### Canonical Key Combiner Formula

Given recipient hybrid public key `(pk_x25519 [32 B], ek_mlkem768 [1184 B])`:

1. **Classical Ephemeral ECDH (`X25519`)**:
   - Generate fresh ephemeral keypair `(eph_sk, eph_pk)` (`eph_pk` is 32 bytes).
   - Compute `ss_ecdh = X25519(eph_sk, pk_x25519)` (32 bytes; reject all-zero shared secret).
2. **Post-Quantum Encapsulation (`ML-KEM-768`)**:
   - Compute `(ct_mlkem, ss_mlkem) = ML-KEM-768.Encaps(ek_mlkem768)` (`ct_mlkem` is 1,088 bytes, `ss_mlkem` is 32 bytes).
3. **Transcript-Bound Key Derivation (`HKDF-SHA-384` or `SHA3-256`)**:
   - Concatenate input key material in fixed order:
     ```text
     ikm = ss_mlkem || ss_ecdh                     # 64 bytes
     ```
   - Build context transcript binding both classical tokens and recipient classical keys (following IETF Hybrid KEM / HPKE best practices; note `ML-KEM` already hashes `ek_mlkem768` internally, and binding `eph_pk || pk_x25519 || ct_mlkem` seals the hybrid transcript):
     ```text
     context = "portquantum.v1.x25519-mlkem768-aes256gcm"
               || eph_pk        # 32 B
               || pk_x25519     # 32 B
               || ct_mlkem      # 1088 B
     ```
   - Derive the 32-byte Data Encryption Key (`dek`):
     ```text
     dek = HKDF-SHA-384(salt=None, ikm=ikm, info=context || caller_aad, length=32)
     ```
   - Zeroize `ss_mlkem`, `ss_ecdh`, and `ikm` in memory where the language allows.
4. **Authenticated DEM (`AES-256-GCM`)**:
   - Generate random 12-byte nonce `nonce` (or derive a deterministic per-encapsulation nonce from `HKDF` since `dek` is single-use!).
   - Compute `aead_ct_and_tag = AES-256-GCM.Encrypt(key=dek, nonce=nonce, plaintext=data, aad=envelope_header || caller_aad)`.

### Recommended Versioned Binary Wire Envelope

Never serialize raw unversioned byte arrays. Use a self-describing header covered by the AEAD `aad`:

```text
+---------------+---------------+-------------------+--------------------+----------------+-----------------------+
| Magic (4 B)   | Alg ID (1 B)  | eph_pk (32 B)     | ct_mlkem (1088 B)  | Nonce (12 B)   | AEAD Ciphertext + Tag |
| "PQv1"        | 0x01          | X25519 ephemeral  | ML-KEM-768 ct      | AES-GCM nonce  | N + 16 bytes          |
+---------------+---------------+-------------------+--------------------+----------------+-----------------------+
|<----------------------------- Passed as AEAD Associated Data (AAD) -------------------->|
```

- **Total Overhead**: `4 + 1 + 32 + 1088 + 12 + 16 = 1,153 bytes`.
- **Large File Optimization**: For multi-megabyte files or DB backups, encapsulate a random 32-byte **Content Encryption Key (CEK)** with the hybrid KEM (or wrap the CEK via `AES-256-GCM` key wrap), so key rotation only re-wraps the 32-byte CEK instead of re-encrypting gigabytes of data.

---

## 2. Composite / Dual Digital Signatures (`ML-DSA-65 + Ed25519`)

When migrating authentication tokens, API signatures, software manifests, or document signing from `Ed25519`, `ECDSA-P256`, or `RSA-PSS`:

### Mandatory Security Rules
1. **Strict Logical `AND` Verification**:
   ```python
   # CORRECT: Both classical and PQC signatures MUST pass
   is_valid = verify_ed25519(pk_ed, msg_bound, sig_ed) and verify_mldsa65(pk_pq, msg_bound, sig_pq)
   ```
   **NEVER** write `verify_classical(...) or verify_pqc(...)`. An `OR` check lets a quantum attacker forge only the `Ed25519` half and bypass `ML-DSA-65` completely.
2. **Domain Separation & Cross-Protocol Binding**:
   - Sign a domain-separated payload that binds the composite algorithm ID so an attacker cannot strip one signature from a composite envelope and replay it into a single-algorithm legacy endpoint:
     ```text
     msg_bound = DomainPrefix("CompositeSig-v1-MLDSA65-Ed25519") || len(context) || context || message
     ```
   - **Independent Keys**: Never share seeds between the classical keypair and the `ML-DSA-65` keypair! Generate `seed_classical` (32 B) and `seed_mldsa` (32 B) independently from a CSPRNG (or derive two independent sub-seeds from a 64-byte master seed via `HKDF-SHA-384` with distinct `info` labels).

### Composite Signature Envelope Format (JSON / JOSE-style or Binary)
For JSON APIs, webhooks, or structured manifests during migration:

```json
{
  "v": 2,
  "alg": "ML-DSA-65+Ed25519",
  "kid": "key-2026-12-primary",
  "sig_classical": "<base64url 64-byte Ed25519 signature>",
  "sig_pqc": "<base64url 3309-byte ML-DSA-65 signature>"
}
```

For compact binary framing:
`Magic ("PSv1", 4 B) || AlgID (0x11 = ML-DSA-65+Ed25519, 1 B) || sig_ed25519 (64 B) || sig_mldsa65 (3309 B)` = **3,378 bytes** fixed length.

---

## 3. Symmetric, Hashing, and KDF Upgrades

Not every cryptographic call needs lattice math. Apply these fast, zero-bloat upgrades to classical symmetric and hash calls flagged during audit:

| Vulnerable / Weak Pattern | Replacement | Migration Notes |
| :--- | :--- | :--- |
| `AES-128-GCM`, `AES-128-CTR`, `AES-128-CBC` | `AES-256-GCM` (or `XChaCha20-Poly1305`) | Doubles key size from 16 B to 32 B to preserve 128-bit post-Grover security and eliminate unauthenticated CBC padding-oracle risks. |
| `3DES` (`DESede`), `DES`, `RC4`, `Blowfish` | `AES-256-GCM` | Classically broken; replace immediately with dual-read migration for stored records. |
| `MD5`, `SHA-1` (anywhere in security paths) | `SHA-384` or `SHA3-256` (`SHA-256` min) | Replace immediately. Note: `SHA-1` inside legacy TOTP (`RFC 6238` HMAC-SHA1) is not broken by collision attacks, though new TOTP deployments should prefer `HMAC-SHA-256`/`512` where authenticator apps support it. |
| `PBKDF2-HMAC-SHA1` / low iterations | `Argon2id` (output = 32 B) or `PBKDF2-HMAC-SHA512` (>=210,000 iters) | Ensure derived key output length is **32 bytes (256 bits)**. |
| `HKDF-SHA256(..., length=16)` | `HKDF-SHA384(..., length=32)` | Never truncate derived symmetric keys to 128 bits. |

---

## 4. Database & Storage Rolling Migration Pattern

When migrating encrypted columns or stored keys in production databases:

1. **Schema Expansion First**:
   - Widen key/signature columns from `VARCHAR(255)`/`CHAR(...)` to `BYTEA`/`BLOB` or `TEXT`.
   - Add an `enc_version SMALLINT NOT NULL DEFAULT 1` column (or inspect the 4-byte envelope magic `"PQv1"`).
2. **Envelope Key Hierarchy (KMS / Root KEK)**:
   - If records use envelope encryption with a local or KMS RSA key (`RSA_OAEP_2048`), introduce a v2 Hybrid KEK (`X25519 + ML-KEM-768`) or symmetric `AES-256-GCM` root KEK alongside v1.
   - Re-wrap existing per-row Data Encryption Keys (DEKs) in batches—**and rotate 128-bit DEKs (`AES-128`) to 256-bit DEKs (`AES-256-GCM`)** by decrypting and re-encrypting sensitive rows against HNDL snapshot theft.
