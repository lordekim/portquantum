# Language Ecosystem PQC Libraries & Code Migration Patterns

Use these verified production libraries and code idioms when migrating source files to Post-Quantum Cryptography. Avoid unmaintained academic research prototypes or pre-FIPS `"Kyber"`/`"Dilithium"` draft crates/packages.

---

## Quick Ecosystem Matrix

| Language | Recommended PQC Libraries | Transport TLS PQC Support |
| :--- | :--- | :--- |
| **Python** | `cryptography` (`mlkem`, `mldsa` via OpenSSL 3.5+), `liboqs-python` (`oqs`) | Python `ssl` module linked against OpenSSL 3.5+ (`X25519MLKEM768` default) |
| **TypeScript / Node.js** | `@noble/post-quantum` (pure audited JS/TS), Node `crypto` (OpenSSL 3.5+) | Node.js builds linked against OpenSSL 3.5+ (`tls.DEFAULT_ECDH_CURVE`) |
| **Go** | Stdlib `crypto/mlkem` (Go 1.24+), `github.com/cloudflare/circl` (`mldsa`, `slhdsa`, `hybrid`) | Stdlib `crypto/tls` enables `X25519MLKEM768` automatically by default |
| **Rust** | `ml-kem`, `ml-dsa`, `slh-dsa` (RustCrypto pure Rust), `aws-lc-rs`, `oqs` | `rustls` (with `aws-lc-rs` crypto provider) negotiates `X25519MLKEM768` by default |
| **Java / Kotlin** | JDK 24+ native JCA (`KEM` JEP 496, `Signature` JEP 497), Bouncy Castle `bcprov-jdk18on` (`1.79+`) | JDK TLS / Conscrypt / Bouncy Castle JSSE (`BCJSSE`) |
| **C# / .NET** | .NET 10 native `System.Security.Cryptography` (`MLKem`, `MLDsa`, `SlhDsa`), `BouncyCastle.Cryptography` | OS TLS stack (Linux OpenSSL 3.5+ / Windows Schannel PQC) |
| **C / C++** | `OpenSSL 3.5+` (native default provider), `AWS-LC`, `BoringSSL`, `liboqs` | OpenSSL 3.5+ `SSL_CTX` (`X25519MLKEM768` default), BoringSSL, AWS-LC |

---

## 1. Python (`pyca/cryptography` & `liboqs-python`)

### Preferred: `pyca/cryptography` (Requires OpenSSL 3.5+ wheel, bundled in modern `cryptography` releases)

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import os

# --- 1. Hybrid Key Encapsulation (X25519 + ML-KEM-768 -> AES-256-GCM) ---
rx_x_sk = x25519.X25519PrivateKey.generate()
rx_pq_sk = mlkem.MLKEM768PrivateKey.generate()
rx_x_pk, rx_pq_pk = rx_x_sk.public_key(), rx_pq_sk.public_key()

# Sender encapsulates
eph_sk = x25519.X25519PrivateKey.generate()
eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
ss_ecdh = eph_sk.exchange(rx_x_pk)
ss_pq, ct_pq = rx_pq_pk.encapsulate()  # Returns (32B shared_secret, 1088B ciphertext)

info = b"portquantum.v1.x25519-mlkem768" + eph_pk_bytes + rx_x_pk.public_bytes_raw() + ct_pq
dek = HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=info).derive(ss_pq + ss_ecdh)

nonce = os.urandom(12)
ciphertext = AESGCM(dek).encrypt(nonce, b"confidential payload", associated_data=eph_pk_bytes + ct_pq)

# --- 2. Hybrid Dual Signatures (ML-DSA-65 + Ed25519) ---
ed_sk = ed25519.Ed25519PrivateKey.generate()
pq_sig_sk = mldsa.MLDSA65PrivateKey.generate()

bound_msg = b"CompositeSig-v1-MLDSA65-Ed25519\x00" + b"order_id=42&amount=1000"
sig_ed = ed_sk.sign(bound_msg)
sig_pq = pq_sig_sk.sign(bound_msg)

# Verification MUST succeed on BOTH keys (raises InvalidSignature on failure)
ed_sk.public_key().verify(sig_ed, bound_msg)
pq_sig_sk.public_key().verify(sig_pq, bound_msg)
```

### Alternative: `liboqs-python` (When `SLH-DSA`, `FN-DSA`, or `HQC` is Needed)
```python
import oqs

with oqs.KeyEncapsulation("ML-KEM-768") as client, oqs.KeyEncapsulation("ML-KEM-768") as server:
    public_key = client.generate_keypair()
    ciphertext, shared_secret_server = server.encap_secret(public_key)
    shared_secret_client = client.decap_secret(ciphertext)
    assert shared_secret_client == shared_secret_server
```

---

## 2. TypeScript / JavaScript / Node.js (`@noble/post-quantum`)

Install audited, zero-native-dependency packages:
```bash
npm install @noble/post-quantum @noble/curves @noble/hashes @noble/ciphers
```

```typescript
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519, ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { concatBytes, randomBytes } from '@noble/hashes/utils.js';

// Hybrid KEM-DEM Encryption
const recipientPq = ml_kem768.keygen();
const recipientXSk = x25519.utils.randomSecretKey();
const recipientXPk = x25519.getPublicKey(recipientXSk);

const ephSk = x25519.utils.randomSecretKey();
const ephPk = x25519.getPublicKey(ephSk);
const ssEcdh = x25519.getSharedSecret(ephSk, recipientXPk);
const { cipherText: ctPq, sharedSecret: ssPq } = ml_kem768.encapsulate(recipientPq.publicKey);

const info = concatBytes(new TextEncoder().encode('portquantum.v1'), ephPk, recipientXPk, ctPq);
const dek = hkdf(sha384, concatBytes(ssPq, ssEcdh), undefined, info, 32);

const nonce = randomBytes(12);
const encrypted = gcm(dek, nonce, concatBytes(ephPk, ctPq)).encrypt(new TextEncoder().encode('secret'));

// Hybrid Dual Signature (ML-DSA-65 + Ed25519)
const dsaKeys = ml_dsa65.keygen();
const edSk = ed25519.utils.randomSecretKey();
const edPk = ed25519.getPublicKey(edSk);

const msg = new TextEncoder().encode('CompositeSig-v1\0payload');
const sigEd = ed25519.sign(msg, edSk);
const sigPq = ml_dsa65.sign(dsaKeys.secretKey, msg);

const isValid = ed25519.verify(sigEd, msg, edPk) && ml_dsa65.verify(dsaKeys.publicKey, msg, sigPq);
```

---

## 3. Go (Standard Library `crypto/mlkem` + Cloudflare `circl`)

Go 1.24+ includes FIPS 203 `crypto/mlkem` in the standard library and enables `X25519MLKEM768` automatically in `crypto/tls`. Use `github.com/cloudflare/circl/sign/mldsa/mldsa65` for FIPS 204 signatures until `crypto/mldsa` is available in your target Go version.

```go
package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
)

func HybridSeal(rxX25519 *ecdh.PublicKey, rxMLKEM *mlkem.EncapsulationKey768, plaintext []byte) ([]byte, error) {
	ephSk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ssECDH, err := ephSk.ECDH(rxX25519)
	if err != nil {
		return nil, err
	}
	// Note parameter order: Encapsulate() returns (sharedKey, ciphertext)
	ssPQ, ctPQ := rxMLKEM.Encapsulate()

	ikm := append(append([]byte{}, ssPQ...), ssECDH...)
	info := append([]byte("portquantum.v1"), ephSk.PublicKey().Bytes()...)
	info = append(info, rxX25519.Bytes()...)
	info = append(info, ctPQ...)

	dek, err := hkdf.Key(sha512.New384, ikm, nil, string(info), 32)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	header := append(ephSk.PublicKey().Bytes(), ctPQ...)
	body := aead.Seal(nil, nonce, plaintext, header)
	return append(append(header, nonce...), body...), nil
}
```

---

## 4. Rust (`rustls` + RustCrypto `ml-kem` & `ml-dsa`)

- **TLS**: Use `rustls` (`0.23+`) with its default `aws-lc-rs` provider—`X25519MLKEM768` is negotiated automatically in TLS 1.3.
- **Application Primitives**: Use RustCrypto crates (`ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `hkdf`, `aes-gcm`, `zeroize`).

```toml
[dependencies]
ml-kem = "0.2"
ml-dsa = "0.1"
x25519-dalek = { version = "2", features = ["static_secrets"] }
ed25519-dalek = { version = "2", features = ["rand_core"] }
aes-gcm = "0.10"
hkdf = "0.12"
sha2 = "0.10"
zeroize = "1"
```

---

## 5. Java / Kotlin (JDK 24+ Native JCA & Bouncy Castle 1.79+)

### JDK 24+ Standard JCA (`JEP 496` ML-KEM & `JEP 497` ML-DSA)
```java
import java.security.*;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KEM;

// ML-KEM-768 Key Encapsulation
KeyPairGenerator kemKpg = KeyPairGenerator.getInstance("ML-KEM");
kemKpg.initialize(NamedParameterSpec.ML_KEM_768);
KeyPair kemKp = kemKpg.generateKeyPair();

KEM kem = KEM.getInstance("ML-KEM");
KEM.Encapsulated enc = kem.newEncapsulator(kemKp.getPublic()).encapsulate();
byte[] pqSharedSecret = enc.key().getEncoded(); // Combine with X25519 via HKDF-SHA384!
byte[] pqCiphertext = enc.encapsulation();

byte[] recovered = kem.newDecapsulator(kemKp.getPrivate()).decapsulate(pqCiphertext).getEncoded();

// ML-DSA-65 Digital Signature
KeyPairGenerator dsaKpg = KeyPairGenerator.getInstance("ML-DSA");
dsaKpg.initialize(NamedParameterSpec.ML_DSA_65);
KeyPair dsaKp = dsaKpg.generateKeyPair();

Signature sig = Signature.getInstance("ML-DSA");
sig.initSign(dsaKp.getPrivate());
sig.update(payloadBytes);
byte[] signatureBytes = sig.sign();
```

### JDK 17 / 21 LTS Fallback: Bouncy Castle (`org.bouncycastle:bcprov-jdk18on:1.80+`)
Register `new BouncyCastleProvider()` and request `"ML-KEM-768"` / `"ML-DSA-65"` via `KeyPairGenerator.getInstance("ML-DSA-65", "BC")` and `Signature.getInstance("ML-DSA-65", "BC")`.

---

## 6. C# / .NET (.NET 10 Native `System.Security.Cryptography`)

```csharp
using System.Security.Cryptography;

// Guard with platform support check (requires OpenSSL 3.5+ on Linux or PQC-enabled Windows CNG)
if (MLKem.IsSupported && MLDsa.IsSupported)
{
    using MLKem recipientKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    byte[] ek = recipientKem.ExportEncapsulationKey();

    using MLKem senderKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, ek);
    senderKem.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);

    byte[] recoveredSecret = recipientKem.Decapsulate(ciphertext);
    // Combine sharedSecret + ECDiffieHellman (X25519/P-256) via HKDF.DeriveKey(HashAlgorithmName.SHA384, ...)

    using MLDsa signer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    byte[] signature = signer.SignData(payloadBytes);
    bool ok = signer.VerifyData(payloadBytes, signature);
}
```
*(For .NET 8 / 9 or platforms where `MLKem.IsSupported` is `false`, use NuGet package `BouncyCastle.Cryptography` `Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator` and `MLDsaSigner`.)*

---

## 7. C / C++ (`OpenSSL 3.5+` Default Provider)

```c
#include <openssl/evp.h>
#include <openssl/err.h>

// Generate ML-KEM-768 keypair natively in OpenSSL 3.5+
EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");

// Sender: Encapsulate
EVP_PKEY_CTX *enc_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
EVP_PKEY_encapsulate_init(enc_ctx, NULL);
size_t ct_len = 0, ss_len = 0;
EVP_PKEY_encapsulate(enc_ctx, NULL, &ct_len, NULL, &ss_len); // Query sizes (1088, 32)
unsigned char ct[1088], ss[32];
EVP_PKEY_encapsulate(enc_ctx, ct, &ct_len, ss, &ss_len);

// Recipient: Decapsulate
EVP_PKEY_CTX *dec_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
EVP_PKEY_decapsulate_init(dec_ctx, NULL);
unsigned char recovered_ss[32];
size_t rec_len = sizeof(recovered_ss);
EVP_PKEY_decapsulate(dec_ctx, recovered_ss, &rec_len, ct, ct_len);
```
