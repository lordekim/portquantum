<div align="center">

<img src="./assets/banner.svg" alt="PortQuantum — Post-Quantum Cryptography Migration Skill & CycloneDX CBOM Auditor" width="100%" />

<br />

[![Agent Skill](https://img.shields.io/badge/Agent_Skill-SKILL.md-38BDF8?style=flat-square&labelColor=0F172A)](./SKILL.md)
[![NIST Standards](https://img.shields.io/badge/NIST-FIPS_203_%C2%B7_204_%C2%B7_205_%C2%B7_206-818CF8?style=flat-square&labelColor=0F172A)](./references/nist-standards-and-sizing.md)
[![Roadmap](https://img.shields.io/badge/Timeline-NIST_IR_8547_%26_CNSA_2.0-34D399?style=flat-square&labelColor=0F172A)](./references/nist-standards-and-sizing.md)
[![CBOM](https://img.shields.io/badge/CBOM-CycloneDX_1.6-F59E0B?style=flat-square&labelColor=0F172A)](./scripts/pqc_audit.py)
[![Python](https://img.shields.io/badge/Python_3.9%2B-Zero_Dependencies-3776AB?style=flat-square&labelColor=0F172A)](./scripts/pqc_audit.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-94A3B8?style=flat-square&labelColor=0F172A)](./LICENSE)

**An open `SKILL.md` package and zero-dependency cryptographic auditor that equips AI coding agents to migrate real-world projects to quantum-resistant cryptography without breaking production.**

[Quick Install](#-quick-install) · [Why a Skill?](#-why-migrate-with-a-dedicated-skill) · [How It Works](#-how-it-works) · [CBOM Auditor CLI](#-standalone-cli--cyclonedx-16-cbom-generator) · [Algorithm & Size Matrix](#-algorithm--wire-size-reference) · [Prompt Cookbook](#-agent-prompt-cookbook)

</div>

---

> [!IMPORTANT]
> **Harvest Now, Decrypt Later (HNDL) is an active threat today.** Encrypted TLS sessions, VPN traffic, and database snapshots captured right now can be decrypted retroactively once Cryptographically Relevant Quantum Computers (CRQCs) execute Shor's algorithm. Under **NIST IR 8547**, legacy public-key cryptography (`RSA`, `ECDH`, `ECDSA`, `Ed25519`, `DH`) enters formal **deprecation after December 31, 2030** and **disallowance after 2035**.

---

## ⚡ Quick Install

Install **PortQuantum** once and any compatible AI coding agent automatically discovers when and how to run PQC audits, design hybrid wire envelopes, and upgrade application and infrastructure cryptography.

### Universal Agent Skills CLI (`npx skills`)

```bash
npx skills add lordekim/portquantum
```

### Direct Git Clone (Per Agent Runtime)

| AI Coding Agent | Project-Local Path *(Team / VCS)* | Global Path *(All Projects)* |
| :--- | :--- | :--- |
| **Claude Code** | `.claude/skills/portquantum` | `~/.claude/skills/portquantum` |
| **Google Antigravity** | `.agents/skills/portquantum` | `~/.gemini/config/skills/portquantum` |
| **OpenAI Codex / Cursor** | `.agents/skills/portquantum` | `~/.agents/skills/portquantum` |
| **Gemini CLI** | `.gemini/skills/portquantum` | `~/.gemini/skills/portquantum` |

```bash
# Example: Install into a repository's shared .agents/skills folder
git clone https://github.com/lordekim/portquantum.git .agents/skills/portquantum
```

---

## 🧠 Why Migrate With a Dedicated Skill?

Out-of-the-box LLMs routinely introduce **subtle cryptographic and architectural bugs** when asked to "upgrade encryption to post-quantum." PortQuantum enforces hard engineering invariants across every phase:

| Common LLM Failure Mode | What PortQuantum Enforces Instead |
| :--- | :--- |
| Treats `ML-KEM` like `RSA_OAEP.encrypt(pub, data)` | Refactors asymmetric encryption into **Hybrid KEM-DEM Envelopes** (`X25519 + ML-KEM-768` → `HKDF-SHA-384` → `AES-256-GCM`) with transcript binding |
| Uses obsolete Round-3 `Kyber768` / `Dilithium3` drafts | Enforces finalized **FIPS 203 (`ML-KEM`)**, **FIPS 204 (`ML-DSA`)**, and **FIPS 205 (`SLH-DSA`)** wire-compatible identifiers |
| Puts `ML-DSA-65` JWTs into browser cookies | Flags the **~4.7 KB** token footprint up front before browsers silently drop >4 KB cookies or `VARCHAR(255)` columns truncate keys |
| Writes `verify_ed25519() OR verify_mldsa()` | Mandates **strict logical `AND`** verification with domain-separated transcripts so a quantum attacker cannot strip the PQC signature |
| Ignores symmetric key halving under Grover's algorithm | Upgrades `AES-128`, `3DES`, `CBC`, `MD5`, and `SHA-1` to **`AES-256-GCM`**, **`ChaCha20-Poly1305`**, and **`SHA-384` / `SHA3`** |
| Overwrites wire formats in-place, breaking live data | Implements **versioned headers (`PQv1`)** and dual-read verification windows for zero-downtime key rotation |

---

## 🔄 How It Works

PortQuantum uses **progressive disclosure**—keeping [SKILL.md](./SKILL.md) lean (~170 lines) while loading specialized deep-dive references only when relevant to your stack:

```mermaid
flowchart LR
    A["1. Discovery (CBOM Scan)"] --> B["2. Triage (HNDL P0 vs Auth P2)"]
    B --> C["3. Sizing (Cookies, MTU & DB)"]
    C --> D["4. Hybrid Upgrade (Code & TLS)"]
    D --> E["5. Verify (Tamper & Audit Gate)"]
```

### Progressive-Disclosure Knowledge Base

| Module | Purpose |
| :--- | :--- |
| [**`SKILL.md`**](./SKILL.md) | Master 5-phase operational runbook, threat model, and verification checklist |
| [**`scripts/pqc_audit.py`**](./scripts/pqc_audit.py) | Zero-dependency static scanner, OpenSSL 3.5+ probe, and **CycloneDX 1.6 CBOM** generator |
| [**`references/nist-standards-and-sizing.md`**](./references/nist-standards-and-sizing.md) | FIPS 203/204/205/206, HQC, NIST IR 8547, CNSA 2.0, and exact byte-dimension tables |
| [**`references/hybrid-construction-patterns.md`**](./references/hybrid-construction-patterns.md) | Transcript-bound KEM-DEM combiners, composite `AND` signatures, and `PQv1` wire framing |
| [**`references/language-ecosystems.md`**](./references/language-ecosystems.md) | Verified production APIs across **Python, TypeScript/Node, Go, Rust, Java, C#/.NET, and C/C++** |
| [**`references/protocols-and-infrastructure.md`**](./references/protocols-and-infrastructure.md) | **TLS 1.3** (`Nginx`, `HAProxy`, `Caddy`, `Envoy`, `OpenSSL 3.5+`), **OpenSSH 10+**, **JWT/JOSE**, **X.509**, and **WireGuard/IPsec** |
| [**`examples/`**](./examples/) | Drop-in Hybrid `X25519 + ML-KEM-768` & `Ed25519 + ML-DSA-65` implementations in Python, TypeScript, and Go |

---

## 🔍 Standalone CLI & CycloneDX 1.6 CBOM Generator

You can run [`scripts/pqc_audit.py`](./scripts/pqc_audit.py) directly in local terminals or CI/CD pipelines—**no `pip install` required** (pure Python 3.9+ standard library):

```bash
python scripts/pqc_audit.py /path/to/project \
  --cbom pqc-cbom.cdx.json \
  --report pqc-migration-report.md \
  --fail-on high
```

### Sample Terminal Output

```text
=== PortQuantum PQC Audit: payment-service ===
Scanned files        : 48
Local OpenSSL stack  : OpenSSL 3.0.13 [UPGRADE RECOMMENDED (< OpenSSL 3.5)]
Findings             : CRITICAL=3 | HIGH=2 | MEDIUM=0 | QUANTUM_SAFE=4
HNDL P0 exposures    : 4

Top Migration Priorities:
  [CRITICAL] [HNDL-P0] src/crypto/envelope.py:19 (PQC-ASYM-001: RSA)
      Code   : cipher = PKCS1_OAEP.new(rsa_public_key)
      Migrate: Hybrid X25519 + ML-KEM-768 (FIPS 203) + HKDF-SHA-384 + AES-256-GCM (KEM-DEM envelope)
  [CRITICAL] src/tls/groups.go:42 (PQC-DRAFT-001: Pre-FIPS-PQC)
      Code   : CurvePreferences: []tls.CurveID{tls.X25519Kyber768Draft00}
      Migrate: Final NIST FIPS 203 (ML-KEM-512/768/1024, X25519MLKEM768) and FIPS 204 (ML-DSA-44/65/87)
  [HIGH] [HNDL-P0] deploy/nginx.conf:14 (PQC-PROTO-001: Legacy-TLS)
      Code   : ssl_protocols TLSv1.2;
      Migrate: TLS 1.3 exclusively (with X25519MLKEM768 / SecP256r1MLKEM768 hybrid key shares)
  [HIGH] src/auth/tokens.ts:27 (PQC-JWT-001: JOSE-Classical)
      Code   : return jwt.sign(claims, privateKey, { algorithm: 'RS256' });
      Migrate: ML-DSA-65 (or Composite ML-DSA-65+ES256 / Ed25519); note ~4.7 KB JWT size exceeds 4 KB browser cookies
```

> [!TIP]
> **Hybrid-Context Aware:** `pqc_audit.py` inspects surrounding context windows so valid hybrid implementations pairing `X25519` with `ML-KEM` (or `Ed25519` with `ML-DSA`) pass `--fail-on high` cleanly with zero false positives, while logging the PQC primitives as `cryptographic-asset` entries in your CycloneDX 1.6 CBOM. Use `# portquantum: ignore` on intentional legacy compatibility lines.

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--cbom <file>` | Emit a standards-compliant **CycloneDX 1.6 CBOM** (`cryptographic-asset` components + NIST quantum security levels) |
| `--report <file>` | Emit a prioritized Markdown migration plan grouping HNDL P0 items ahead of P2 auth upgrades |
| `--json` | Emit structured JSON findings to `stdout` for automated agent or CI parsing |
| `--fail-on <level>` | Exit with code `1` if findings meet or exceed `critical`, `high`, or `medium` (default: `none`) |

---

## 📊 Algorithm & Wire-Size Reference

### Recommended Replacement Mapping

| Classical Primitive | Quantum Vulnerability | Default Hybrid Target *(NIST Cat 3)* | Strict CNSA 2.0 / Pure PQC *(Cat 5)* |
| :--- | :--- | :--- | :--- |
| **TLS 1.3 ECDHE** (`X25519`, `P-256`) | Shor *(HNDL P0)* | **`X25519MLKEM768`** | `ML-KEM-1024` / `SecP384r1MLKEM1024` |
| **OpenSSH KEX** (`curve25519-sha256`) | Shor *(HNDL P0)* | **`mlkem768x25519-sha256`** *(OpenSSH 9.9/10+)* | `mlkem1024-sha384` |
| **RSA-OAEP / ECIES / NaCl Box** | Shor *(HNDL P0)* | **`X25519 + ML-KEM-768` + `AES-256-GCM`** | `ML-KEM-1024` + `AES-256-GCM` |
| **ECDSA / Ed25519 / RSA Signatures** | Shor *(Forgery)* | **Composite `ML-DSA-65 + Ed25519`** | `ML-DSA-87` |
| **Root CA / Firmware Signing** | Shor *(Long-Lived Trust)* | **`SLH-DSA-SHA2-192s`** *(FIPS 205)* | `SLH-DSA-SHA2-256s` or HSM `LMS`/`XMSS` |
| **Packet-Constrained Signatures** | Shor *(Forgery)* | **`ML-DSA-44`** or **`FN-DSA-512`** *(FIPS 206)* | `ML-DSA-87` |
| **AES-128 / 3DES / CBC / RC4** | Grover / Classical | **`AES-256-GCM`** or **`ChaCha20-Poly1305`** | `AES-256-GCM` |
| **MD5 / SHA-1 / Weak KDFs** | Collision / Grover | **`SHA-384`**, **`SHA3-256`**, **`HKDF-SHA-384`** | `SHA-384` or `SHA-512` |

### Byte-Size Impact at a Glance

| Primitive | Public Key (`pk` / `ek`) | Ciphertext or Signature | Wire / Storage Impact |
| :--- | ---: | ---: | :--- |
| Classical `X25519` | `32 B` | `32 B` | Fits anywhere |
| Classical `Ed25519` | `32 B` | `64 B` | Fits 4 KB cookies & `VARCHAR(255)` |
| Classical `RSA-2048` | `256 B` | `256 B` | Fits 4 KB cookies |
| **Hybrid `X25519MLKEM768`** | **`1,216 B`** | **`1,120 B`** | Fits 1 TCP/TLS flight; minimal latency impact |
| **`ML-KEM-768`** *(FIPS 203)* | **`1,184 B`** | **`1,088 B`** | Widen key columns to `BYTEA` / `BLOB` / `TEXT` |
| **`ML-DSA-65`** *(FIPS 204)* | **`1,952 B`** | **`3,309 B`** | Base64 JWT is **~4.7 KB** — exceeds 4 KB browser cookies |
| **`FN-DSA-512`** *(FIPS 206)* | **`897 B`** | **`~666 B`** | Compact option when MTU/header caps are rigid |
| **`SLH-DSA-SHA2-192s`** *(FIPS 205)* | **`48 B`** | **`16,224 B`** | Ideal for offline root CAs & OS package manifests |

---

## 🌐 Supported Language & Runtime Ecosystems

| Ecosystem | Production PQC Stack Covered in [`language-ecosystems.md`](./references/language-ecosystems.md) | Reference Example |
| :--- | :--- | :--- |
| **Python** | `pyca/cryptography` (`mlkem`, `mldsa` on OpenSSL 3.5+), `liboqs-python` | [`python_hybrid_envelope.py`](./examples/python_hybrid_envelope.py) |
| **TypeScript / Node.js** | `@noble/post-quantum`, `@noble/curves`, Node.js TLS (OpenSSL 3.5+) | [`typescript_noble_pqc.ts`](./examples/typescript_noble_pqc.ts) |
| **Go** | Standard library `crypto/mlkem` & `crypto/tls` (Go 1.24+), Cloudflare `circl` | [`go_mlkem_hybrid.go`](./examples/go_mlkem_hybrid.go) |
| **Rust** | `rustls` (`aws-lc-rs` default `X25519MLKEM768`), RustCrypto `ml-kem` & `ml-dsa` | Covered in reference guide |
| **Java / Kotlin** | JDK 24+ native JCA (`JEP 496` `KEM`, `JEP 497` `ML-DSA`), Bouncy Castle `1.79+` | Covered in reference guide |
| **C# / .NET** | .NET 10 native `System.Security.Cryptography` (`MLKem`, `MLDsa`, `SlhDsa`), BouncyCastle | Covered in reference guide |
| **C / C++** | `OpenSSL 3.5+` default provider (`EVP_PKEY_Q_keygen`), `AWS-LC`, `BoringSSL`, `liboqs` | Covered in reference guide |

---

## 💬 Agent Prompt Cookbook

<details open>
<summary><strong>1. Full Codebase Audit + CBOM + Prioritized Migration Plan</strong></summary>

```text
Use the portquantum skill to audit this repository for quantum-vulnerable cryptography.
Generate a CycloneDX 1.6 CBOM (pqc-cbom.cdx.json) and a migration report, separating
Harvest-Now-Decrypt-Later P0 exposures from signature/auth upgrades, and check our
DB schemas and cookie/header limits before proposing code changes.
```

</details>

<details>
<summary><strong>2. Migrate RSA-OAEP / ECDH Encryption to Hybrid ML-KEM-768 Envelopes</strong></summary>

```text
Migrate our RSA-OAEP and AES-128 encryption helpers to a versioned Hybrid X25519 +
ML-KEM-768 + HKDF-SHA-384 + AES-256-GCM envelope using portquantum. Keep backward-compatible
v1 decryption working during rollout and add tamper/implicit-rejection unit tests.
```

</details>

<details>
<summary><strong>3. Harden TLS 1.3, Nginx/Envoy, and OpenSSH Infrastructure</strong></summary>

```text
Upgrade our Nginx, Envoy, Dockerfile OpenSSL base images, and sshd_config files to
negotiate post-quantum hybrid key exchange (X25519MLKEM768 and mlkem768x25519-sha256)
with 256-bit post-Grover symmetric ciphers in compliance with NIST IR 8547.
```

</details>

<details>
<summary><strong>4. Upgrade API Signatures / Webhooks to Composite ML-DSA-65 + Ed25519</strong></summary>

```text
Migrate our Ed25519 webhook and artifact signing module to composite ML-DSA-65 + Ed25519
dual signatures with domain separation, strict AND verification, and key-ID rotation.
```

</details>

---

## 📄 License

Distributed under the [MIT License](./LICENSE).
