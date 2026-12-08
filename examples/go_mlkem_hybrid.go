// Reference Implementation: Hybrid X25519 + ML-KEM-768 Envelope Encryption in Go (1.24+ stdlib).
//
// Uses zero third-party dependencies:
//   - crypto/mlkem (FIPS 203 ML-KEM-768)
//   - crypto/ecdh  (X25519)
//   - crypto/hkdf  (HKDF-SHA-384)
//   - crypto/aes + crypto/cipher (AES-256-GCM)

package examples

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

const (
	envelopeHeaderLen = 4 + 1 + 32 + mlkem.CiphertextSize768 + 12 // 1137 bytes
)

var envelopeMagic = []byte{'P', 'Q', 'v', '1', 0x01}

type HybridRecipientKey struct {
	X25519 *ecdh.PrivateKey
	MLKEM  *mlkem.DecapsulationKey768
}

func GenerateHybridRecipientKey() (*HybridRecipientKey, error) {
	xSk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pqSk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	return &HybridRecipientKey{X25519: xSk, MLKEM: pqSk}, nil
}

func deriveHybridDEK(ssPQ, ssECDH, ephPK, rxPK, ctPQ, aad []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ssPQ)+len(ssECDH))
	ikm = append(ikm, ssPQ...)
	ikm = append(ikm, ssECDH...)

	info := make([]byte, 0, 48+len(ephPK)+len(rxPK)+len(ctPQ)+len(aad))
	info = append(info, "portquantum.v1.x25519-mlkem768-aes256gcm"...)
	info = append(info, ephPK...)
	info = append(info, rxPK...)
	info = append(info, ctPQ...)
	info = append(info, aad...)

	return hkdf.Key(sha512.New384, ikm, nil, string(info), 32)
}

func HybridEncrypt(rxX25519 *ecdh.PublicKey, rxMLKEM *mlkem.EncapsulationKey768, plaintext, aad []byte) ([]byte, error) {
	ephSk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPK := ephSk.PublicKey().Bytes()

	ssECDH, err := ephSk.ECDH(rxX25519)
	if err != nil {
		return nil, err
	}
	ssPQ, ctPQ := rxMLKEM.Encapsulate()

	dek, err := deriveHybridDEK(ssPQ, ssECDH, ephPK, rxX25519.Bytes(), ctPQ, aad)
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

	header := make([]byte, 0, envelopeHeaderLen)
	header = append(header, envelopeMagic...)
	header = append(header, ephPK...)
	header = append(header, ctPQ...)
	header = append(header, nonce...)

	fullAAD := append(append([]byte{}, header...), aad...)
	ciphertext := aead.Seal(nil, nonce, plaintext, fullAAD)
	return append(header, ciphertext...), nil
}

func HybridDecrypt(rx *HybridRecipientKey, envelope, aad []byte) ([]byte, error) {
	if len(envelope) < envelopeHeaderLen+16 {
		return nil, errors.New("envelope truncated")
	}
	if !bytes.Equal(envelope[:5], envelopeMagic) {
		return nil, errors.New("unsupported PQC envelope version")
	}

	ephPKBytes := envelope[5:37]
	ctPQ := envelope[37 : 37+mlkem.CiphertextSize768]
	nonce := envelope[37+mlkem.CiphertextSize768 : envelopeHeaderLen]
	header := envelope[:envelopeHeaderLen]
	body := envelope[envelopeHeaderLen:]

	ephPK, err := ecdh.X25519().NewPublicKey(ephPKBytes)
	if err != nil {
		return nil, err
	}
	ssECDH, err := rx.X25519.ECDH(ephPK)
	if err != nil {
		return nil, err
	}
	ssPQ, err := rx.MLKEM.Decapsulate(ctPQ)
	if err != nil {
		return nil, err
	}

	dek, err := deriveHybridDEK(ssPQ, ssECDH, ephPKBytes, rx.X25519.PublicKey().Bytes(), ctPQ, aad)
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

	fullAAD := append(append([]byte{}, header...), aad...)
	return aead.Open(nil, nonce, body, fullAAD)
}
