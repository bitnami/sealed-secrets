package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Hybrid RSA-OAEP + ML-KEM-768 envelope (format version 2).
//
// The original format starts with the big-endian uint16 length of the
// RSA-OAEP ciphertext, which is never zero. A ciphertext starting with two
// zero bytes is therefore a versioned envelope, and the third byte is its
// format version:
//
//	0x00 0x00                     versioned envelope marker
//	0x02                          format version: RSA-OAEP-SHA256 + ML-KEM-768
//	uint16 (big-endian)           length of the RSA-OAEP ciphertext
//	RSA-OAEP ciphertext           encrypts a random 32-byte secret, with the scope label as OAEP label
//	ML-KEM-768 ciphertext         1088 bytes
//	AES-256-GCM ciphertext + tag  zero nonce; additional data is every byte above
//
// The AES-256-GCM key is derived with HKDF-SHA256 from both shared secrets.
// The HKDF info binds the format version, the scope label, both KEM
// ciphertexts and both public keys (see hybridKey).
//
// Because the whole envelope header, including the version byte, is
// authenticated as AES-GCM additional data and is part of the key
// derivation, it cannot be altered or stripped. Decrypt never falls back to
// the RSA-only path for a versioned envelope.
const (
	envelopeVersionMLKEM768 byte = 0x02

	// envelopeMarkerSize is the size of the 0x00 0x00 marker plus the version byte.
	envelopeMarkerSize = 3

	// hybridSecretBytes is the size of the random secret encrypted with RSA-OAEP.
	hybridSecretBytes = 32
)

// hybridKDFContext separates the HKDF derivation from any other use of the
// same secrets.
const hybridKDFContext = "bitnami.com/sealed-secrets v2 RSA-OAEP-SHA256+ML-KEM-768 HKDF-SHA256 AES-256-GCM"

// isVersionedEnvelope reports whether ciphertext uses a versioned format
// rather than the original RSA-OAEP one.
func isVersionedEnvelope(ciphertext []byte) bool {
	return len(ciphertext) >= 2 && ciphertext[0] == 0 && ciphertext[1] == 0
}

func encryptMLKEMHybrid(rnd io.Reader, pubKey *PublicKey, plaintext, label []byte) ([]byte, error) {
	rsaSecret := make([]byte, hybridSecretBytes)
	if _, err := io.ReadFull(rnd, rsaSecret); err != nil {
		return nil, err
	}
	rsaCiphertext, err := rsa.EncryptOAEP(sha256.New(), rnd, pubKey.RSA, rsaSecret, label)
	if err != nil {
		return nil, err
	}
	if len(rsaCiphertext) > math.MaxUint16 {
		return nil, fmt.Errorf("RSA ciphertext too long: %d bytes", len(rsaCiphertext))
	}

	mlkemSecret, mlkemCiphertext := pubKey.MLKEM.Encapsulate()

	header := make([]byte, 0, envelopeMarkerSize+2+len(rsaCiphertext)+len(mlkemCiphertext))
	header = append(header, 0x00, 0x00, envelopeVersionMLKEM768)
	// #nosec G115 -- checked against math.MaxUint16 above
	header = binary.BigEndian.AppendUint16(header, uint16(len(rsaCiphertext)))
	header = append(header, rsaCiphertext...)
	header = append(header, mlkemCiphertext...)

	aead, err := hybridAEAD(rsaSecret, mlkemSecret, pubKey, label, rsaCiphertext, mlkemCiphertext)
	if err != nil {
		return nil, err
	}

	// The derived key is only used once, so a zero nonce is ok.
	zeroNonce := make([]byte, aead.NonceSize())
	// #nosec G407 -- the derived key is single-use, so a zero nonce is safe
	sealed := aead.Seal(nil, zeroNonce, plaintext, header)
	return append(header, sealed...), nil
}

// mlkemHybridEnvelope is a parsed format version 2 ciphertext.
type mlkemHybridEnvelope struct {
	// header is every byte that precedes the AES-GCM ciphertext. It is
	// authenticated as AES-GCM additional data.
	header          []byte
	rsaCiphertext   []byte
	mlkemCiphertext []byte
	aesCiphertext   []byte
}

func parseMLKEMHybridEnvelope(ciphertext []byte) (*mlkemHybridEnvelope, error) {
	if len(ciphertext) < envelopeMarkerSize {
		return nil, ErrTooShort
	}
	if !isVersionedEnvelope(ciphertext) {
		return nil, errors.New("not a versioned SealedSecret ciphertext")
	}
	if v := ciphertext[2]; v != envelopeVersionMLKEM768 {
		return nil, fmt.Errorf("unsupported SealedSecret ciphertext format version %d", v)
	}

	rest := ciphertext[envelopeMarkerSize:]
	if len(rest) < 2 {
		return nil, ErrTooShort
	}
	rsaLen := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < rsaLen+mlkem.CiphertextSize768 {
		return nil, ErrTooShort
	}
	rsaCiphertext := rest[:rsaLen]
	mlkemCiphertext := rest[rsaLen : rsaLen+mlkem.CiphertextSize768]
	aesCiphertext := rest[rsaLen+mlkem.CiphertextSize768:]

	return &mlkemHybridEnvelope{
		header:          ciphertext[:len(ciphertext)-len(aesCiphertext)],
		rsaCiphertext:   rsaCiphertext,
		mlkemCiphertext: mlkemCiphertext,
		aesCiphertext:   aesCiphertext,
	}, nil
}

func (e *mlkemHybridEnvelope) open(rnd io.Reader, privKey *PrivateKey, label []byte) ([]byte, error) {
	rsaSecret, err := rsa.DecryptOAEP(sha256.New(), rnd, privKey.RSA, e.rsaCiphertext, label)
	if err != nil {
		return nil, err
	}
	if len(rsaSecret) != hybridSecretBytes {
		return nil, errors.New("invalid RSA-OAEP secret length")
	}
	mlkemSecret, err := privKey.MLKEM.Decapsulate(e.mlkemCiphertext)
	if err != nil {
		return nil, err
	}

	aead, err := hybridAEAD(rsaSecret, mlkemSecret, privKey.Public(), label, e.rsaCiphertext, e.mlkemCiphertext)
	if err != nil {
		return nil, err
	}
	zeroNonce := make([]byte, aead.NonceSize())
	return aead.Open(nil, zeroNonce, e.aesCiphertext, e.header)
}

func hybridAEAD(rsaSecret, mlkemSecret []byte, pubKey *PublicKey, label, rsaCiphertext, mlkemCiphertext []byte) (cipher.AEAD, error) {
	key, err := hybridKey(rsaSecret, mlkemSecret, pubKey, label, rsaCiphertext, mlkemCiphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// hybridKey combines the RSA-OAEP and ML-KEM-768 shared secrets into the
// AES-256-GCM key:
//
//	key  = HKDF-SHA256(ikm = rsaSecret || mlkemSecret, salt = none, info, 32)
//	info = hybridKDFContext || lp(version) || lp(label) ||
//	       lp(RSA-OAEP ciphertext) || lp(ML-KEM-768 ciphertext) ||
//	       lp(PKCS#1 DER of the RSA public key) || lp(ML-KEM-768 encapsulation key)
//
// where lp(x) is the big-endian uint32 length of x followed by x.
//
// Binding both ciphertexts and both public keys keeps the derived key secure
// as long as either component is: an attacker who can break RSA still
// cannot predict the key without the ML-KEM shared secret, and the reverse
// is also true. Binding the label means that recovering and re-encrypting
// the RSA secret under another label cannot move a secret to a different
// namespace or name.
func hybridKey(rsaSecret, mlkemSecret []byte, pubKey *PublicKey, label, rsaCiphertext, mlkemCiphertext []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(rsaSecret)+len(mlkemSecret))
	ikm = append(ikm, rsaSecret...)
	ikm = append(ikm, mlkemSecret...)

	info := []byte(hybridKDFContext)
	for _, field := range [][]byte{
		{envelopeVersionMLKEM768},
		label,
		rsaCiphertext,
		mlkemCiphertext,
		x509.MarshalPKCS1PublicKey(pubKey.RSA),
		pubKey.MLKEM.Bytes(),
	} {
		// #nosec G115 -- every field is far smaller than 4 GiB
		info = binary.BigEndian.AppendUint32(info, uint32(len(field)))
		info = append(info, field...)
	}

	return hkdf.Key(sha256.New, ikm, nil, string(info), sessionKeyBytes)
}
