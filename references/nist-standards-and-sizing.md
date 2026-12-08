# NIST Post-Quantum Cryptography Standards, Timelines & Byte Sizing

This reference consolidates finalized NIST FIPS standards, migration mandates, security categories, and exact artifact byte dimensions for engineering capacity planning.

---

## 1. Regulatory Timelines & Mandates

### NIST IR 8547 (*Transition to Post-Quantum Cryptography Standards*, Finalized Oct 2026)
- **Immediate Priority**: Migrate key establishment (`FIPS 203 ML-KEM`) and symmetric encryption (`AES-256`) to stop **Harvest Now, Decrypt Later (HNDL)** interception of confidential data.
- **After December 31, 2030**: Classical quantum-vulnerable public-key algorithms (`RSA`, `ECDSA`, `EdDSA`, `ECDH`, `FFDHE/DH`, `DSA`) at standard security levels are **deprecated**. High-impact federal systems must complete PQC key-establishment adoption by Dec 31, 2030 and digital signatures by Dec 31, 2031.
- **After December 31, 2035**: Quantum-vulnerable classical public-key algorithms are **disallowed**.
- **Hybrid Allowance**: Approved hybrid key-establishment constructions (such as `X25519MLKEM768` and `SecP256r1MLKEM768`) remain explicitly permissible during and beyond the transition window as long as the PQC component meets FIPS 203 requirements.

### NSA CNSA 2.0 (Commercial National Security Algorithm Suite 2.0)
For national security systems, high-assurance defense, and strict compliance profiles:
- **Key Establishment**: `ML-KEM-1024` (Category 5)
- **Digital Signatures**: `ML-DSA-87` (Category 5)
- **Firmware / Software / Boot Signing**: `LMS` or `XMSS` (SP 800-208 stateful hash-based; strictly when signing keys reside in HSMs preventing state reuse) or `ML-DSA-87`
- **Symmetric Encryption**: `AES-256`
- **Hashing**: `SHA-384` or `SHA-512`

---

## 2. NIST Quantum Security Categories

| Category | Classical / Quantum Security Benchmark | Recommended Use Case |
| :--- | :--- | :--- |
| **Category 1** | At least as hard to break as **AES-128** (exhaustive key search) | Constrained IoT/embedded devices with short data lifetimes |
| **Category 2** | At least as hard to break as **SHA-256 / SHA3-256** (collision search) | Bandwidth-constrained web/API signatures (`ML-DSA-44`) |
| **Category 3** | At least as hard to break as **AES-192** | **Recommended Enterprise & Web Default** (`ML-KEM-768`, `ML-DSA-65`) |
| **Category 5** | At least as hard to break as **AES-256** | **High-Assurance, CNSA 2.0, Long-Lived (>15 yr) Secrets & Root CAs** (`ML-KEM-1024`, `ML-DSA-87`) |

---

## 3. Exact Byte Dimensions of NIST PQC Algorithms

### Key Encapsulation Mechanisms — FIPS 203 (`ML-KEM`)

*Derived from CRYSTALS-Kyber. Module-Lattice-With-Errors (MLWE). IND-CCA2 secure with implicit rejection.*

| Parameter Set | Security Cat | Encapsulation Key (`ek` / Public) | Decapsulation Key (`dk` / Private) | Ciphertext (`ct`) | Shared Secret (`ss`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`ML-KEM-512`** | Cat 1 | 800 B | 1,632 B *(or 64 B seed)* | 768 B | 32 B |
| **`ML-KEM-768`** *(Default)* | Cat 3 | **1,184 B** | **2,400 B** *(or 64 B seed)* | **1,088 B** | **32 B** |
| **`ML-KEM-1024`** *(CNSA 2.0)* | Cat 5 | 1,568 B | 3,168 B *(or 64 B seed)* | 1,568 B | 32 B |

#### Common Hybrid TLS / HPKE Group Sizes
- **`X25519MLKEM768`** (TLS NamedGroup `0x11EC`):
  - Client Key Share (`X25519` 32 B + `ML-KEM-768` `ek` 1,184 B) = **1,216 B**
  - Server Key Share (`X25519` 32 B + `ML-KEM-768` `ct` 1,088 B) = **1,120 B**
  - Combined Raw Secret Material before KDF = **64 B** (32 B + 32 B)
- **`SecP256r1MLKEM768`** (FIPS-compliant classical curve + ML-KEM-768):
  - Client Key Share (65 B uncompressed P-256 + 1,184 B) = **1,249 B**
  - Server Key Share (65 B uncompressed P-256 + 1,088 B) = **1,153 B**

---

### Primary Digital Signatures — FIPS 204 (`ML-DSA`)

*Derived from CRYSTALS-Dilithium. Module-LWE / Module-SIS. Fast keygen, signing, and verification.*

| Parameter Set | Security Cat | Public Key (`pk`) | Private Key (`sk`) | Signature (`sig`) | Base64url Sig Length |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`ML-DSA-44`** | Cat 2 | 1,312 B | 2,560 B *(or 32 B seed)* | 2,420 B | 3,227 chars |
| **`ML-DSA-65`** *(Default)* | Cat 3 | **1,952 B** | **4,032 B** *(or 32 B seed)* | **3,309 B** | **4,412 chars** |
| **`ML-DSA-87`** *(CNSA 2.0)* | Cat 5 | 2,592 B | 4,896 B *(or 32 B seed)* | 4,627 B | 6,170 chars |

> **Seed Storage Tip**: FIPS 204 allows storing ML-DSA private keys as their 32-byte generation seed (`ξ`) and expanding them deterministically in memory at load time. Prefer seed-based PKCS#8 formats wherever supported to avoid 4 KB secret blobs in vaults.

---

### Stateless Hash-Based Signatures — FIPS 205 (`SLH-DSA`)

*Derived from SPHINCS+. Security depends **exclusively** on hash function properties (SHA-2 or SHAKE), offering complete mathematical independence from lattice cryptography. Tiny keys, large signatures, slower signing.*

- **`s` ("small") variants**: Smaller signatures, significantly slower signing (~50–500 ms). Ideal for offline root CAs, OS packages, and firmware signing where signing happens once and verification is fast.
- **`f` ("fast") variants**: Much faster signing (~5–30 ms), larger signatures (~17–50 KB).

| Parameter Set (SHA2 / SHAKE identical sizes) | Security Cat | Public Key (`pk`) | Private Key (`sk`) | Signature (`sig`) |
| :--- | :---: | :---: | :---: | :---: |
| **`SLH-DSA-*-128s`** | Cat 1 | 32 B | 64 B | 7,856 B |
| **`SLH-DSA-*-128f`** | Cat 1 | 32 B | 64 B | 17,088 B |
| **`SLH-DSA-*-192s`** | Cat 3 | **48 B** | **96 B** | **16,224 B** |
| **`SLH-DSA-*-192f`** | Cat 3 | 48 B | 96 B | 35,664 B |
| **`SLH-DSA-*-256s`** | Cat 5 | **64 B** | **128 B** | **29,792 B** |
| **`SLH-DSA-*-256f`** | Cat 5 | 64 B | 128 B | 49,856 B |

---

### Additional Standardized / Pipeline Schemes (`FN-DSA` & `HQC`)

1. **`FN-DSA` (FIPS 206 / Falcon)** — *Compact NTRU-Lattice Signatures*:
   - **`FN-DSA-512`** (Cat 1): Public key **897 B**, Signature **~666 B**.
   - **`FN-DSA-1024`** (Cat 5): Public key **1,793 B**, Signature **~1,280 B**.
   - **When to use**: Protocols with hard packet-size ceilings (e.g., DNSSEC, constrained mTLS chains, compact tokens) where `ML-DSA`'s 2.4–4.6 KB signature breaks transport MTU/header limits.
   - **Implementation Warning**: Signing uses Gaussian sampling over exact IEEE-754 floating-point or emulated fixed-point arithmetic. **Never** use unverified third-party Falcon implementations or compile with `--ffast-math` / non-standard FPU rounding modes, which leak the private key via side-channels. Stick to `ML-DSA` unless signature compactness is strictly required.
2. **`HQC` (Hamming Quasi-Cyclic)** — *Code-Based Backup KEM*:
   - Selected by NIST as the non-lattice backup KEM to `ML-KEM`, relying on error-correcting code syndrome decoding rather than lattices. Larger keys/ciphertexts (`HQC-128` `pk` ~2,249 B, `ct` ~4,481 B; `HQC-192` `pk` ~4,522 B, `ct` ~9,026 B). Use only when explicit non-lattice KEM diversity is required.

---

## 4. Common Pitfalls & Anti-Patterns to Prevent

1. **Confusing CRYSTALS-Kyber Round-3 Drafts with Final `FIPS 203 ML-KEM`**:
   - Pre-standardization `"Kyber768"` is **wire-incompatible** with final `FIPS 203 ML-KEM-768` (domain separation and `ek` hashing changed in the final FIPS standard). Always migrate deprecated `kyber768`/`dilithium3` identifiers to `ML-KEM-768` and `ML-DSA-65`.
2. **Using Stateful Hash Signatures (`LMS` / `XMSS`) in Stateless Microservices**:
   - `LMS` and `XMSS` require monotonic state updates on every signature. If a container restarts from a snapshot, forks, or reuses a state index **even once**, the private key is catastrophically compromised. In cloud/application software, always use **stateless** `ML-DSA` (FIPS 204) or `SLH-DSA` (FIPS 205).
3. **Forgetting Symmetric Key Derivation Sizing**:
   - Pairing `ML-KEM-1024` (256-bit security) with `AES-128` or a 128-bit KDF output bottleneck wastes the post-quantum strength. Always derive at least **32 bytes (256 bits)** of key material via `HKDF-SHA-384`, `HKDF-SHA-512`, or `SHAKE256`.
