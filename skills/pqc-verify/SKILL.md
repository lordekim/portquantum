---
name: pqc-verify
description: >-
  Validates a Post-Quantum Cryptography migration by running the CycloneDX CBOM
  zero-high regression gate, verifying OpenSSL 3.5+ / runtime PQC support, and
  executing ML-KEM implicit-rejection, hybrid downgrade/strip resistance, and
  payload byte-size boundary checks. Also triggered by the /pqc-verify slash
  command. Don't use for initial discovery reports (use pqc-audit) or writing
  initial migration code (use pqc-migrate or pqc-harden).
license: MIT
metadata:
  author: lordekim
  version: "1.1.0"
---

# `/pqc-verify` — Post-Quantum Migration Verification & Security Gate

Execute this verification checklist to prove that a PQC migration is cryptographically sound, tamper-resistant, wire-size safe, and free of residual quantum-vulnerable primitives.

## Verification Checklist

### 1. Run the CBOM Regression Gate

Execute [scripts/pqc_audit.py](./scripts/pqc_audit.py) with `--fail-on high` (or `--fail-on critical` if legacy signatures are intentionally staged for a later phase):

```bash
python <this_skill_dir>/scripts/pqc_audit.py <target_path> \
  --cbom pqc-cbom.cdx.json \
  --fail-on high
```

- Confirm exit code `0`.
- Verify that every `# portquantum: ignore` suppression in the diff corresponds exclusively to an intentional, read-only `v1` backward-compatibility path with a documented deprecation ticket or sunset date.
- Confirm the generated `pqc-cbom.cdx.json` positively inventories the new `ML-KEM`, `ML-DSA` / `SLH-DSA`, and `AES-256-GCM` / `SHA-384` assets under `components`.

### 2. Negative Cryptographic & Downgrade Tests

Verify (and add missing automated tests if absent) all four security invariants:

1. **Round-Trip Integrity**: Hybrid `encapsulate -> decapsulate -> AEAD open` recovers exact plaintext; composite `sign -> verify` passes on unmodified messages.
2. **ML-KEM Implicit Rejection (IND-CCA2)**: Flipping 1 bit in the `ML-KEM` ciphertext slice produces a distinct pseudorandom shared secret that causes `AES-256-GCM` tag authentication failure without leaking timing or padding errors.
3. **Hybrid Classical-Half Tamper Test**: Flipping 1 bit in *only* the `X25519` ephemeral public key (for KEM) or *only* the `Ed25519`/`ECDSA` signature slice (for composite signatures) **must fail** decryption/verification.
4. **Hybrid PQC-Half Strip / Tamper Test**: Flipping 1 bit in *only* the `ML-DSA` signature slice or truncating the PQC signature **must fail** verification (proving no accidental `OR` fallback exists).

### 3. Wire-Size & Infrastructure Boundary Checks

- **Database Persistence**: Exercise a full-length PQC public key (`1,184`–`2,592` B) and signature (`3,309`–`4,627` B) through ORM/SQL write+read tests to ensure no `VARCHAR` truncation.
- **HTTP Transport**: Confirm tokens >4 KB are never written to `Set-Cookie` headers and pass cleanly through configured proxy header buffers.
- **Live TLS / SSH Handshake (When Applicable)**: Confirm `X25519MLKEM768` (TLS 1.3) or `mlkem768x25519-sha256` (OpenSSH) is negotiated when tested with an OpenSSL 3.5+ or OpenSSH 9.9+ client.

### 4. Final Sign-Off Summary

Report a concise pass/fail matrix covering: **CBOM Gate**, **Hybrid Tamper Tests**, **Size Boundaries**, and **Runtime OpenSSL/TLS Readiness**.
