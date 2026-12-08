/**
 * Reference Implementation: Hybrid Post-Quantum Encryption & Dual Signatures in TypeScript.
 *
 * Dependencies (pure audited JS/TS, works in Node.js, Deno, Bun, and Browsers):
 *   npm install @noble/post-quantum @noble/curves @noble/hashes @noble/ciphers
 */

import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { x25519, ed25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha384 } from '@noble/hashes/sha2.js';
import { gcm } from '@noble/ciphers/aes.js';
import { concatBytes, randomBytes } from '@noble/hashes/utils.js';

const ENVELOPE_MAGIC = new Uint8Array([0x50, 0x51, 0x76, 0x31]); // "PQv1"
const ALG_HYBRID_KEM = new Uint8Array([0x01]);
const SIG_DOMAIN = new TextEncoder().encode('CompositeSig-v1-MLDSA65-Ed25519\0');

export interface HybridPublicKey {
  x25519PublicKey: Uint8Array;  // 32 bytes
  mlkemPublicKey: Uint8Array;   // 1184 bytes
}

export interface HybridKeyPair extends HybridPublicKey {
  x25519SecretKey: Uint8Array;  // 32 bytes
  mlkemSecretKey: Uint8Array;   // 2400 bytes
}

export function generateHybridKemKeyPair(): HybridKeyPair {
  const x25519SecretKey = x25519.utils.randomSecretKey();
  const x25519PublicKey = x25519.getPublicKey(x25519SecretKey);
  const pq = ml_kem768.keygen();
  return {
    x25519PublicKey,
    x25519SecretKey,
    mlkemPublicKey: pq.publicKey,
    mlkemSecretKey: pq.secretKey,
  };
}

export function hybridEncrypt(
  recipient: HybridPublicKey,
  plaintext: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const ephSk = x25519.utils.randomSecretKey();
  const ephPk = x25519.getPublicKey(ephSk);
  const ssEcdh = x25519.getSharedSecret(ephSk, recipient.x25519PublicKey);
  const { cipherText: ctMlkem, sharedSecret: ssMlkem } = ml_kem768.encapsulate(
    recipient.mlkemPublicKey,
  );

  const info = concatBytes(
    new TextEncoder().encode('portquantum.v1.x25519-mlkem768-aes256gcm'),
    ephPk,
    recipient.x25519PublicKey,
    ctMlkem,
    aad,
  );
  const dek = hkdf(sha384, concatBytes(ssMlkem, ssEcdh), undefined, info, 32);

  const nonce = randomBytes(12);
  const header = concatBytes(ENVELOPE_MAGIC, ALG_HYBRID_KEM, ephPk, ctMlkem, nonce);
  const body = gcm(dek, nonce, concatBytes(header, aad)).encrypt(plaintext);
  return concatBytes(header, body);
}

export function hybridDecrypt(
  recipient: HybridKeyPair,
  envelope: Uint8Array,
  aad: Uint8Array = new Uint8Array(0),
): Uint8Array {
  const headerLen = 4 + 1 + 32 + 1088 + 12;
  if (envelope.length < headerLen + 16) {
    throw new Error('Envelope truncated');
  }
  if (
    envelope[0] !== 0x50 ||
    envelope[1] !== 0x51 ||
    envelope[2] !== 0x76 ||
    envelope[3] !== 0x31 ||
    envelope[4] !== 0x01
  ) {
    throw new Error('Unsupported PQC envelope header');
  }

  const ephPk = envelope.subarray(5, 37);
  const ctMlkem = envelope.subarray(37, 37 + 1088);
  const nonce = envelope.subarray(37 + 1088, headerLen);
  const header = envelope.subarray(0, headerLen);
  const body = envelope.subarray(headerLen);

  const ssEcdh = x25519.getSharedSecret(recipient.x25519SecretKey, ephPk);
  const ssMlkem = ml_kem768.decapsulate(ctMlkem, recipient.mlkemSecretKey);

  const info = concatBytes(
    new TextEncoder().encode('portquantum.v1.x25519-mlkem768-aes256gcm'),
    ephPk,
    recipient.x25519PublicKey,
    ctMlkem,
    aad,
  );
  const dek = hkdf(sha384, concatBytes(ssMlkem, ssEcdh), undefined, info, 32);
  return gcm(dek, nonce, concatBytes(header, aad)).decrypt(body);
}

export interface CompositeSignature {
  ed25519Sig: Uint8Array; // 64 bytes
  mldsa65Sig: Uint8Array; // 3309 bytes
}

export function compositeSign(
  edSecretKey: Uint8Array,
  mldsaSecretKey: Uint8Array,
  message: Uint8Array,
): CompositeSignature {
  const bound = concatBytes(SIG_DOMAIN, message);
  return {
    ed25519Sig: ed25519.sign(bound, edSecretKey),
    mldsa65Sig: ml_dsa65.sign(mldsaSecretKey, bound),
  };
}

export function compositeVerify(
  edPublicKey: Uint8Array,
  mldsaPublicKey: Uint8Array,
  message: Uint8Array,
  sig: CompositeSignature,
): boolean {
  const bound = concatBytes(SIG_DOMAIN, message);
  // Strict logical AND: tampering with either signature MUST fail verification
  return (
    ed25519.verify(sig.ed25519Sig, bound, edPublicKey) &&
    ml_dsa65.verify(mldsaPublicKey, bound, sig.mldsa65Sig)
  );
}
