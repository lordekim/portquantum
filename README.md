# PortQuantum (`SKILL.md`)

**An open Agent Skill and zero-dependency CBOM auditor that teaches LLM coding agents how to migrate software projects to NIST-standardized Post-Quantum Cryptography (PQC).**

Compatible with **Claude Code**, **OpenAI Codex**, **Google Antigravity**, **Cursor**, **Gemini CLI**, **GitHub Copilot**, and the `npx skills` (`SKILL.md`) ecosystem.

---

## Why Migrate Now?

1. **Harvest Now, Decrypt Later (HNDL)**: Adversaries capture encrypted TLS traffic, VPN tunnels, and encrypted database backups today to decrypt once Cryptographically Relevant Quantum Computers (CRQCs) run **Shor's algorithm**, which completely breaks RSA, Diffie-Hellman, ECDH (`X25519`, `P-256`), ECDSA, and Ed25519.
2. **Finalized NIST FIPS Standards & Deadlines**:
   - **FIPS 203 (`ML-KEM`)**: Module-lattice Key Encapsulation Mechanism (primary replacement for RSA/ECDH key establishment).
   - **FIPS 204 (`ML-DSA`)**: Module-lattice Digital Signature Algorithm (primary replacement for RSA/ECDSA/Ed25519 signatures).
   - **FIPS 205 (`SLH-DSA`)**: Stateless hash-based signature backup for root CAs, firmware, and archival signing.
   - **FIPS 206 (`FN-DSA`) & `HQC`**: Compact NTRU-lattice signatures and code-based backup KEMs.
   - **NIST IR 8547**: Deprecates legacy quantum-vulnerable public-key algorithms after **December 31, 2030** and disallows them after **2035**, while explicitly endorsing **hybrid constructions** (such as `X25519MLKEM768`) across the transition.
3. **Engineering Traps LLMs Miss Without a Skill**:
   - `ML-KEM` is a **KEM**, not a drop-in `RSA_OAEP.encrypt(pub, payload)` cipher—it requires **KEM-DEM envelope refactoring** (`X25519 + ML-KEM-768 -> HKDF-SHA-384 -> AES-256-GCM`).
   - Artifact sizes grow **10x–60x** (`ML-DSA-65` JWTs exceed **4.6 KB**, silently breaking browser 4 KB cookie limits and `VARCHAR(255)` columns).
   - Pre-FIPS draft identifiers (`Kyber768`, `Dilithium3`) are **wire-incompatible** with finalized FIPS 203/204 standards.
   - Hybrid signature verifiers must enforce **strict `AND` logic** (`verify_classical AND verify_pqc`) with domain separation to prevent quantum strip/downgrade attacks.

---

## Install in Your AI Coding Agent

### Option 1: Universal Agent Skills CLI (`npx skills`)

```bash
npx skills add lordekim/portquantum
```

### Option 2: Direct Git Clone (Per Agent)

```bash
# Claude Code (global or project-local .claude/skills/portquantum)
git clone https://github.com/lordekim/portquantum.git ~/.claude/skills/portquantum

# Google Antigravity / OpenAI Codex / Cursor (project-local)
git clone https://github.com/lordekim/portquantum.git .agents/skills/portquantum

# Gemini CLI (global)
git clone https://github.com/lordekim/portquantum.git ~/.gemini/skills/portquantum
```

### Example Prompts to Trigger the Skill

- *"Audit this repository for quantum-vulnerable encryption, generate a CycloneDX CBOM, and migrate our crypto to hybrid Post-Quantum."*
- *"Upgrade our RSA-OAEP payload encryption and AES-128 cipher helpers to NIST FIPS 203 ML-KEM-768 hybrid envelope encryption with backward-compatible decryption."*
- *"Harden our Nginx TLS, OpenSSH configs, and JWT auth service for NIST IR 8547 / CNSA 2.0 Post-Quantum readiness."*

---

## Standalone CLI: Cryptographic Audit & CycloneDX 1.6 CBOM Generator

`scripts/pqc_audit.py` works out of the box with **Python 3.9+ standard library only** (zero `pip` dependencies):

```bash
python scripts/pqc_audit.py /path/to/your/project \
  --cbom pqc-cbom.cdx.json \
  --report pqc-migration-report.md \
  --fail-on high
```

What it detects:
- **Shor-Vulnerable Asymmetric Crypto (`CRITICAL`/`HIGH`)**: Standalone `RSA`, `DH`/`FFDHE`, `ECDH`/`X25519`, `ECDSA`, `Ed25519`, NaCl `box`, and classical JOSE/JWT (`RS256`, `ES256`, `PS256`, `EdDSA`), with smart hybrid-context awareness so valid `X25519 + ML-KEM` and `Ed25519 + ML-DSA` constructions aren't penalized.
- **Wire-Incompatible Draft PQC (`CRITICAL`)**: Legacy Round-3 `Kyber512/768/1024` and `Dilithium2/3/5` calls that must be upgraded to `FIPS 203 ML-KEM` and `FIPS 204 ML-DSA`.
- **Grover-Weakened & Broken Symmetric/Hash Primitives**: `AES-128`, unauthenticated `CBC`/`ECB`, `3DES`, `RC4`, `MD5`, `SHA-1`, and `< TLS 1.3` transport configs.
- **Positive Quantum-Safe Inventory (`SAFE`)**: Inventories `ML-KEM`, `ML-DSA`, `SLH-DSA`, `FN-DSA`, `X25519MLKEM768`, `mlkem768x25519-sha256`, `AES-256-GCM`, `ChaCha20-Poly1305`, and `SHA-384`/`SHA3` into a **CycloneDX 1.6 CBOM** (`cryptographic-asset` components).

---

## Repository Structure

```text
portquantum/
├── SKILL.md                                    # Core operational runbook & progressive-disclosure skill
├── scripts/
│   └── pqc_audit.py                            # Zero-dependency PQC scanner & CycloneDX 1.6 CBOM generator
├── references/
│   ├── nist-standards-and-sizing.md            # FIPS 203/204/205/206, NIST IR 8547, CNSA 2.0 & exact byte tables
│   ├── hybrid-construction-patterns.md         # Safe KEM-DEM combiners, Composite AND-signatures & wire envelopes
│   ├── language-ecosystems.md                  # Python, TypeScript/Node, Go, Rust, Java (JDK 24+), .NET 10, C/C++ (OpenSSL 3.5+)
│   └── protocols-and-infrastructure.md         # TLS 1.3 (Nginx/HAProxy/Caddy/Envoy), OpenSSH 10+, JWT/JOSE, X.509, VPNs
└── examples/
    ├── python_hybrid_envelope.py               # Python pyca/cryptography Hybrid X25519+ML-KEM-768 & Ed25519+ML-DSA-65
    ├── typescript_noble_pqc.ts                 # TypeScript @noble/post-quantum Hybrid KEM-DEM & Composite Signatures
    └── go_mlkem_hybrid.go                      # Go 1.24+ stdlib crypto/mlkem + crypto/ecdh + AES-256-GCM
```

---

## Quick Algorithm Cheat Sheet

| Classical Primitive | Recommended Hybrid PQC Default (NIST Cat 3) | Strict CNSA 2.0 / Pure PQC (Cat 5) |
| :--- | :--- | :--- |
| **TLS 1.3 Key Exchange** | `X25519MLKEM768` (or `SecP256r1MLKEM768`) | `ML-KEM-1024` / `SecP384r1MLKEM1024` |
| **SSH Key Exchange** | `mlkem768x25519-sha256` (OpenSSH 9.9 / 10.0+) | `mlkem1024-sha384` |
| **RSA-OAEP / ECIES Encryption** | `X25519 + ML-KEM-768` + `HKDF-SHA-384` + `AES-256-GCM` | `ML-KEM-1024` + `HKDF-SHA-384` + `AES-256-GCM` |
| **ECDSA / Ed25519 / RSA Signatures** | Composite `ML-DSA-65 + Ed25519` (or `ECDSA-P256`) | `ML-DSA-87` |
| **Root CA / Firmware Signing** | `SLH-DSA-SHA2-192s` (FIPS 205) | `SLH-DSA-SHA2-256s` or HSM-bound `LMS`/`XMSS` |
| **Symmetric & Hashing** | `AES-256-GCM` / `ChaCha20-Poly1305` + `SHA-384` / `SHA3-256` | `AES-256-GCM` + `SHA-384` / `SHA-512` |

---

## License

Released under the [MIT License](./LICENSE).
