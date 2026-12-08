---
name: pqc-harden
description: >-
  Hardens transport, authentication, and infrastructure configurations for
  Post-Quantum Cryptography: TLS 1.3 X25519MLKEM768 (OpenSSL 3.5+, Nginx,
  HAProxy, Caddy, Envoy), OpenSSH 9.9/10.0+ (mlkem768x25519-sha256), JWT/JOSE
  ML-DSA token sizing and JWKS rotation, X.509 ML-DSA/SLH-DSA PKI certificates,
  and WireGuard (Rosenpass) / IPsec (RFC 9370). Also triggered by the
  /pqc-harden slash command. Don't use for read-only CBOM audits (use
  pqc-audit) or application-layer KEM-DEM source code refactoring (use
  pqc-migrate).
license: MIT
metadata:
  author: lordekim
  version: "1.1.0"
---

# `/pqc-harden` — Transport, PKI, Token & Infrastructure PQC Hardening

Upgrade TLS proxies, container base images, OpenSSH configs, JWT/OIDC token plumbing, X.509 PKI scripts, and VPN tunnels to NIST IR 8547 / FIPS 203–205 post-quantum standards. Apply scoped changes if the user passes a specific target (e.g., `/pqc-harden nginx`, `/pqc-harden ssh`, `/pqc-harden jwt`).

## Hardening Procedure

Read [references/protocols-and-infrastructure.md](./references/protocols-and-infrastructure.md) and apply the relevant upgrades below:

### 1. TLS 1.3 Hybrid Key Exchange (`X25519MLKEM768`) — *HNDL P0*

- Ensure base Dockerfiles / runtime environments link against **OpenSSL 3.5+**, **BoringSSL**, **AWS-LC**, **Go 1.24+**, or **Rustls 0.23+** (native `ML-KEM` support without legacy `oqs-provider` hacks).
- Enforce `TLSv1.3` minimum where client compatibility allows (TLS 1.2 does not negotiate `X25519MLKEM768`).
- Configure hybrid group preference with graceful classical fallback during transition:
  - Groups: `X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256` (or pure `SecP384r1MLKEM1024` / `ML-KEM-1024` for strict CNSA 2.0 profiles).
  - TLS 1.3 CipherSuites: prioritize 256-bit post-Grover AEAD (`TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`).
- Raise reverse-proxy header buffers (`large_client_header_buffers 4 16k;` in Nginx, `--max-http-header-size=32768` in Node.js, `max_request_headers_kb` in Envoy) whenever PQC JWTs or mTLS certs traverse HTTP headers.

### 2. OpenSSH 9.9 / 10.0+ Key Exchange — *HNDL P0*

- Upgrade `sshd_config` and `ssh_config` to prioritize NIST hybrid ML-KEM:
  - `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512`
  - `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr`
  - `MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com`

### 3. JWT / JOSE / OIDC Token Architecture

- **Never place `ML-DSA-65` (~4.7 KB) or `ML-DSA-87` (~6.5 KB) JWTs directly into browser cookies** (browsers enforce a 4 KB per-cookie ceiling and drop oversized cookies silently).
- Migrate browser auth cookies to **256-bit opaque session IDs** (or BFF sessions) while using `ML-DSA-65` JWTs in `Authorization: Bearer` service-to-service headers.
- Pin each `kid` in JWKS verification to its single allowed `alg` to block algorithm-confusion downgrades.

### 4. X.509 PKI, Internal mTLS & VPNs

- **Internal mTLS / Service Mesh**: Issue `ML-DSA-65` leaf certificates chained to an `ML-DSA-87` or `SLH-DSA-SHA2-192s` Root CA (`openssl genpkey -algorithm ML-DSA-65` on OpenSSL 3.5+).
- **Public Web TLS**: Prioritize `X25519MLKEM768` session key exchange immediately while retaining CA-supported classical leaf certs (or dual certs) until browser PQC CA trust rollout completes.
- **VPNs**: Pair WireGuard with **Rosenpass** PQC PSK rotation, or enable **IKEv2 RFC 9370** `ke1_mlkem768` in strongSwan 6.0+.

### 5. Verify Handshakes

Provide or run verification commands (`openssl s_client -tls1_3 -groups X25519MLKEM768`, `ssh -vvv`), then recommend **`/pqc-verify`** to validate the repository CBOM gate.
