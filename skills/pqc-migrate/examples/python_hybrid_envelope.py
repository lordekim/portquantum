#!/usr/bin/env python3
"""
Reference Implementation: Hybrid Post-Quantum KEM-DEM Envelope & Composite Signatures.

Algorithms:
  - Encryption : X25519 + ML-KEM-768 (FIPS 203) -> HKDF-SHA-384 -> AES-256-GCM
  - Signatures : Ed25519 + ML-DSA-65 (FIPS 204) strict dual-verification (AND logic)

Requirements:
  pip install "cryptography>=45.0.0"  # Bundles OpenSSL 3.5+ with native ML-KEM & ML-DSA
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ENVELOPE_MAGIC = b"PQv1"
ALG_X25519_MLKEM768_AES256GCM = b"\x01"
X25519_PK_LEN = 32
MLKEM768_CT_LEN = 1088
AES_GCM_NONCE_LEN = 12
HEADER_LEN = 4 + 1 + X25519_PK_LEN + MLKEM768_CT_LEN + AES_GCM_NONCE_LEN  # 1137 bytes

SIG_MAGIC = b"PSv1"
ALG_MLDSA65_ED25519 = b"\x11"
ED25519_SIG_LEN = 64
MLDSA65_SIG_LEN = 3309
COMPOSITE_SIG_DOMAIN = b"CompositeSig-v1-MLDSA65-Ed25519\x00"


@dataclass(frozen=True)
class HybridKemPublicKey:
    x25519_pk: x25519.X25519PublicKey
    mlkem_pk: mlkem.MLKEM768PublicKey


@dataclass(frozen=True)
class HybridKemPrivateKey:
    x25519_sk: x25519.X25519PrivateKey
    mlkem_sk: mlkem.MLKEM768PrivateKey

    def public_key(self) -> HybridKemPublicKey:
        return HybridKemPublicKey(
            x25519_pk=self.x25519_sk.public_key(),
            mlkem_pk=self.mlkem_sk.public_key(),
        )


def generate_hybrid_kem_keypair() -> HybridKemPrivateKey:
    return HybridKemPrivateKey(
        x25519_sk=x25519.X25519PrivateKey.generate(),
        mlkem_sk=mlkem.MLKEM768PrivateKey.generate(),
    )


def _derive_dek(
    ss_mlkem: bytes,
    ss_ecdh: bytes,
    eph_pk_bytes: bytes,
    rx_x25519_pk_bytes: bytes,
    ct_mlkem: bytes,
    aad: bytes,
) -> bytes:
    transcript = (
        b"portquantum.v1.x25519-mlkem768-aes256gcm"
        + eph_pk_bytes
        + rx_x25519_pk_bytes
        + ct_mlkem
        + aad
    )
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=None,
        info=transcript,
    ).derive(ss_mlkem + ss_ecdh)


def hybrid_encrypt(recipient: HybridKemPublicKey, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Encrypt arbitrary data using Hybrid X25519 + ML-KEM-768 + AES-256-GCM."""
    eph_sk = x25519.X25519PrivateKey.generate()
    eph_pk_bytes = eph_sk.public_key().public_bytes_raw()
    rx_x_bytes = recipient.x25519_pk.public_bytes_raw()

    ss_ecdh = eph_sk.exchange(recipient.x25519_pk)
    ss_mlkem, ct_mlkem = recipient.mlkem_pk.encapsulate()

    dek = _derive_dek(ss_mlkem, ss_ecdh, eph_pk_bytes, rx_x_bytes, ct_mlkem, aad)
    nonce = os.urandom(AES_GCM_NONCE_LEN)
    header = ENVELOPE_MAGIC + ALG_X25519_MLKEM768_AES256GCM + eph_pk_bytes + ct_mlkem + nonce
    ciphertext_and_tag = AESGCM(dek).encrypt(nonce, plaintext, header + aad)
    return header + ciphertext_and_tag


def hybrid_decrypt(recipient: HybridKemPrivateKey, envelope: bytes, aad: bytes = b"") -> bytes:
    """Decrypt a PQv1 Hybrid X25519 + ML-KEM-768 + AES-256-GCM envelope."""
    if len(envelope) < HEADER_LEN + 16:
        raise ValueError("Envelope truncated")
    if envelope[:4] != ENVELOPE_MAGIC or envelope[4:5] != ALG_X25519_MLKEM768_AES256GCM:
        raise ValueError("Unsupported envelope magic or algorithm version")

    offset = 5
    eph_pk_bytes = envelope[offset : offset + X25519_PK_LEN]
    offset += X25519_PK_LEN
    ct_mlkem = envelope[offset : offset + MLKEM768_CT_LEN]
    offset += MLKEM768_CT_LEN
    nonce = envelope[offset : offset + AES_GCM_NONCE_LEN]
    offset += AES_GCM_NONCE_LEN

    header = envelope[:HEADER_LEN]
    aead_body = envelope[HEADER_LEN:]

    eph_pk = x25519.X25519PublicKey.from_public_bytes(eph_pk_bytes)
    ss_ecdh = recipient.x25519_sk.exchange(eph_pk)
    ss_mlkem = recipient.mlkem_sk.decapsulate(ct_mlkem)
    rx_x_bytes = recipient.x25519_sk.public_key().public_bytes_raw()

    dek = _derive_dek(ss_mlkem, ss_ecdh, eph_pk_bytes, rx_x_bytes, ct_mlkem, aad)
    return AESGCM(dek).decrypt(nonce, aead_body, header + aad)


@dataclass(frozen=True)
class CompositeVerifyKey:
    ed25519_pk: ed25519.Ed25519PublicKey
    mldsa_pk: mldsa.MLDSA65PublicKey


@dataclass(frozen=True)
class CompositeSigningKey:
    ed25519_sk: ed25519.Ed25519PrivateKey
    mldsa_sk: mldsa.MLDSA65PrivateKey

    def verify_key(self) -> CompositeVerifyKey:
        return CompositeVerifyKey(
            ed25519_pk=self.ed25519_sk.public_key(),
            mldsa_pk=self.mldsa_sk.public_key(),
        )


def generate_composite_signing_key() -> CompositeSigningKey:
    return CompositeSigningKey(
        ed25519_sk=ed25519.Ed25519PrivateKey.generate(),
        mldsa_sk=mldsa.MLDSA65PrivateKey.generate(),
    )


def composite_sign(signer: CompositeSigningKey, message: bytes) -> bytes:
    bound = COMPOSITE_SIG_DOMAIN + message
    sig_ed = signer.ed25519_sk.sign(bound)
    sig_pq = signer.mldsa_sk.sign(bound)
    return SIG_MAGIC + ALG_MLDSA65_ED25519 + sig_ed + sig_pq


def composite_verify(verifier: CompositeVerifyKey, message: bytes, signature_blob: bytes) -> bool:
    expected_len = 4 + 1 + ED25519_SIG_LEN + MLDSA65_SIG_LEN
    if len(signature_blob) != expected_len:
        return False
    if signature_blob[:4] != SIG_MAGIC or signature_blob[4:5] != ALG_MLDSA65_ED25519:
        return False

    sig_ed = signature_blob[5 : 5 + ED25519_SIG_LEN]
    sig_pq = signature_blob[5 + ED25519_SIG_LEN :]
    bound = COMPOSITE_SIG_DOMAIN + message

    try:
        # BOTH classical and post-quantum signatures MUST verify
        verifier.ed25519_pk.verify(sig_ed, bound)
        verifier.mldsa_pk.verify(sig_pq, bound)
        return True
    except InvalidSignature:
        return False
