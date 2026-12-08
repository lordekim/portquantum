# Protocols, Transport, Tokens & Infrastructure PQC Migration Guide

Use this reference when migrating TLS web servers, reverse proxies, SSH hosts, JWT/JOSE token systems, X.509 PKI certificates, and VPN tunnels to Post-Quantum Cryptography.

---

## 1. TLS 1.3 Hybrid Key Exchange (`X25519MLKEM768`)

Transport key exchange is the **#1 HNDL priority**. Note that TLS migration has **two independent layers**:
1. **Session Key Establishment (`KeyShare`)**: Protects payload confidentiality against Harvest-Now-Decrypt-Later. Upgrade immediately to **`X25519MLKEM768`** (with fallback to `X25519` and `SecP256r1MLKEM768` / `P-256` for older clients). Works **today** even while still presenting classical ECDSA/RSA leaf certificates!
2. **Authentication (`Certificate` & `CertificateVerify`)**: Protects against active man-in-the-middle impersonation by a live quantum computer. Migrate to `ML-DSA-65` / dual-cert chains as client trust stores and CAs roll out PQC intermediates before 2030.

### OpenSSL 3.5+ (System / Default Provider)
OpenSSL 3.5+ natively supports `ML-KEM`, `ML-DSA`, and `SLH-DSA` in its default provider (no third-party `oqs-provider` plugin needed) and enables `X25519MLKEM768` by default in TLS 1.3.

In `/etc/ssl/openssl.cnf` (to enforce hybrid PQC preference explicitly while preserving classical fallback):
```ini
[ssl_sect]
system_default = system_default_sect

[system_default_sect]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256
CipherSuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```
> **Strict CNSA 2.0 / Pure-PQC Mode**: Remove `:X25519:P-256` and restrict `CipherSuites` to `TLS_AES_256_GCM_SHA384` with `ML-KEM-1024` / `SecP384r1MLKEM1024` once all connecting peers support PQC.

Verify handshake negotiation with OpenSSL 3.5+:
```bash
openssl s_client -connect example.com:443 -tls1_3 -groups X25519MLKEM768 2>&1 | grep -iE "Server Temp Key|Negotiated TLS1.3 group|Peer Temp Key"
```

### Nginx (Linked with OpenSSL 3.5+ or BoringSSL/AWS-LC)
```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;
ssl_prefer_server_ciphers off;

# Accommodate larger PQC tokens / mTLS certificate headers if using PQC auth:
large_client_header_buffers 4 16k;
```

### HAProxy (Linked with OpenSSL 3.5+ or AWS-LC)
```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256
    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
```

### Caddy (Go 1.24+ Standard Library `crypto/tls`)
Caddy compiled with Go 1.24+ negotiates **`X25519MLKEM768` automatically out of the box** on all TLS 1.3 endpoints. Ensure TLS 1.2 (which lacks PQC key shares) is disabled for high-security services:
```caddyfile
example.com {
    tls {
        protocols tls1.3
    }
    reverse_proxy localhost:8080
}
```

### Envoy Proxy (BoringSSL)
Ensure TLS 1.3 minimum protocol and include `X25519MLKEM768` in `ecdh_curves`:
```yaml
common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_3
    tls_maximum_protocol_version: TLSv1_3
    ecdh_curves:
      - X25519MLKEM768
      - X25519
      - P-256
```

---

## 2. SSH Infrastructure (OpenSSH 9.9 & 10.0+)

OpenSSH 9.9 introduced NIST `mlkem768x25519-sha256`, and **OpenSSH 10.0+** enables it by default while warning on non-post-quantum handshakes.

Harden `/etc/ssh/sshd_config` and `/etc/ssh/ssh_config`:
```sshconfig
# Post-Quantum Hybrid Key Exchange (NIST ML-KEM-768 + X25519 primary, NTRU Prime fallback)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512

# Post-Grover 256-bit Authenticated Symmetric Ciphers
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes256-ctr

# Strong Integrity MACs
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
```

Verify active SSH key exchange:
```bash
ssh -vvv user@host exit 2>&1 | grep "kex: algorithm:"
# Expected: debug1: kex: algorithm: mlkem768x25519-sha256
```

---

## 3. JWT, JOSE, COSE & OAuth / OIDC Tokens

Migrating `RS256`, `PS256`, `ES256`, or `EdDSA` tokens to IETF JOSE/COSE `ML-DSA` algorithms (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) introduces a major **wire-size architectural shift**:

| JWT Algorithm | Raw Signature Size | Base64url Signature | Typical Complete JWT Size | Fits 4 KB Browser Cookie? |
| :--- | :---: | :---: | :---: | :---: |
| `ES256` / `EdDSA` | 64 B | 86 chars | ~250–450 B | Yes |
| `RS256` (2048-bit) | 256 B | 342 chars | ~500–700 B | Yes |
| **`ML-DSA-44`** | 2,420 B | 3,227 chars | ~3.5–3.8 KB | Barely (fragile with claims) |
| **`ML-DSA-65`** | 3,309 B | 4,412 chars | **~4.7–5.2 KB** | **NO (Silently dropped by browsers!)** |
| **`ML-DSA-87`** | 4,627 B | 6,170 chars | **~6.5–7.0 KB** | **NO** |

### Safe JWT Migration Checklist
1. **Browser Cookies**: Replace stateless PQC JWT cookies with **256-bit opaque session identifiers** backed by Redis/DB, OR use Backend-for-Frontend (BFF) session cookies while keeping `ML-DSA-65` JWTs strictly for service-to-service `Authorization: Bearer <token>` headers.
2. **Reverse Proxy Header Buffers**: Increase `large_client_header_buffers` (Nginx), `max-header-size` (Node.js `--max-http-header-size=32768`), or Envoy `max_request_headers_kb` to at least **16–32 KB** before switching issuers to `ML-DSA-65`.
3. **JWKS Endpoint Rotation**:
   - Publish both legacy (`ES256`/`EdDSA`) and PQC (`ML-DSA-65`, `kty: "AKP"` per IETF JOSE ML-DSA spec) keys with distinct `kid` values in `/.well-known/jwks.json`.
   - Enforce strict algorithm allowlisting in `jwt.verify(token, key, { algorithms: ['ML-DSA-65'] })` — never trust the unverified header `alg` field dynamically without pinning each `kid` to its single permitted `alg`.

---

## 4. X.509 Certificates, mTLS & PKI (`OpenSSL 3.5+`)

### Generating `ML-DSA` Keys & Certificates with OpenSSL 3.5+
```bash
# 1. Generate an ML-DSA-87 Root CA key and self-signed certificate
openssl genpkey -algorithm ML-DSA-87 -out root-ca.key
openssl req -x509 -new -key root-ca.key -subj "/CN=QuantumSafe Root CA" -days 3650 -sha384 -out root-ca.crt

# 2. Generate an ML-DSA-65 Service Leaf key and CSR (for internal mTLS / gRPC)
openssl genpkey -algorithm ML-DSA-65 -out service.key
openssl req -new -key service.key -subj "/CN=payments.internal" -out service.csr

# 3. Sign the Leaf Certificate
openssl x509 -req -in service.csr -CA root-ca.crt -CAkey root-ca.key -CAcreateserial -days 365 -sha384 -out service.crt
```

### Public Web PKI vs Internal mTLS Strategy
- **Internal mTLS / Service Mesh / VPN PKI**: You control both client and server trust stores. Migrate directly to `ML-DSA-65` leaf certificates + `ML-DSA-87` (or `SLH-DSA-SHA2-192s`) offline root CAs once all mesh proxies run OpenSSL 3.5+ / BoringSSL / Go 1.24+ / Rustls.
- **Public-Facing Web TLS**: Browsers validate public CA chains slowly due to handshake size constraints (Merkle Tree Certificates / compact chains). Configure **dual certificates** on your TLS terminator if needed, and prioritize **`X25519MLKEM768` TLS 1.3 key exchange immediately**, which protects traffic confidentiality even with classical ECDSA leaf certs.

---

## 5. VPNs: WireGuard & IPsec

- **WireGuard**: Classic WireGuard uses `Curve25519` handshake + optional 256-bit `PresharedKey` (PSK) mixed via BLAKE2s/HKDF. Because WireGuard's symmetric layer (`ChaCha20-Poly1305`) and 256-bit PSK mixer are already Grover-resistant, layer a post-quantum key-exchange daemon such as **Rosenpass** (`Classic McEliece + ML-KEM-768`) to rotate the WireGuard 256-bit `PresharedKey` every 2 minutes, achieving continuous post-quantum forward secrecy without patching the kernel module.
- **IPsec / IKEv2**: Enable **RFC 9370** (*Multiple Key Exchanges in IKEv2*) with **RFC 9242** intermediate exchanges in strongSwan 6.0+ (`aes256gcm16-prfsha384-ecp384-ke1_mlkem768` or `x25519-ke1_mlkem768`).
