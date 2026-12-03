package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

const (
	sessionKeyBytes = 32
)

// ErrTooShort indicates the provided data is too short to be valid.
var ErrTooShort = errors.New("SealedSecret data is too short")

// errNoKey is returned when none of the available private keys can decrypt a ciphertext.
var errNoKey = errors.New("no key could decrypt secret")

// PublicKey is the public half of a sealing key pair.
//
// RSA is always set. MLKEM is set when the key pair also carries an
// ML-KEM-768 (FIPS 203) key; Encrypt then produces post-quantum hybrid
// ciphertexts instead of RSA-OAEP only ones.
type PublicKey struct {
	RSA   *rsa.PublicKey
	MLKEM *mlkem.EncapsulationKey768
}

// PrivateKey is a sealing key pair: an RSA key, optionally paired with an
// ML-KEM-768 (FIPS 203) key.
type PrivateKey struct {
	RSA   *rsa.PrivateKey
	MLKEM *mlkem.DecapsulationKey768
}

// Public returns the public half of the key pair.
func (k *PrivateKey) Public() *PublicKey {
	pub := &PublicKey{RSA: &k.RSA.PublicKey}
	if k.MLKEM != nil {
		pub.MLKEM = k.MLKEM.EncapsulationKey()
	}
	return pub
}

// Fingerprint returns the fingerprint identifying the key pair, which is
// the fingerprint of its RSA public key.
func (k *PrivateKey) Fingerprint() (string, error) {
	return PublicKeyFingerprint(&k.RSA.PublicKey)
}

// PublicKeyFingerprint returns a fingerprint for a public key.
func PublicKeyFingerprint(rp *rsa.PublicKey) (string, error) {
	sp, err := ssh.NewPublicKey(rp)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(sp), nil
}

// Encrypt encrypts plaintext for pubKey.
//
// If pubKey carries an ML-KEM-768 key, the output uses the versioned hybrid
// RSA-OAEP + ML-KEM-768 format (see docs/developer/crypto.md). Otherwise it
// uses the original RSA-OAEP format produced by HybridEncrypt.
func Encrypt(rnd io.Reader, pubKey *PublicKey, plaintext, label []byte) ([]byte, error) {
	if pubKey.MLKEM == nil {
		return HybridEncrypt(rnd, pubKey.RSA, plaintext, label)
	}
	return encryptMLKEMHybrid(rnd, pubKey, plaintext, label)
}

// Decrypt decrypts a ciphertext produced by Encrypt or HybridEncrypt.
// The private keys map has a fingerprint of each public key as the map key.
//
// Ciphertexts in the hybrid RSA-OAEP + ML-KEM-768 format are only ever
// decrypted through the hybrid path, with keys that have an ML-KEM-768 part.
func Decrypt(rnd io.Reader, privKeys map[string]*PrivateKey, ciphertext, label []byte) ([]byte, error) {
	if !isVersionedEnvelope(ciphertext) {
		// TODO(mkm): use the key fingerprint encoded in ciphertext (if present) instead of trying all the possible keys
		for _, privKey := range privKeys {
			if secret, err := singleDecrypt(rnd, privKey.RSA, ciphertext, label); err == nil {
				return secret, nil
			}
		}
		return nil, errNoKey
	}

	env, err := parseMLKEMHybridEnvelope(ciphertext)
	if err != nil {
		return nil, err
	}
	for _, privKey := range privKeys {
		if privKey.MLKEM == nil {
			continue
		}
		if secret, err := env.open(rnd, privKey, label); err == nil {
			return secret, nil
		}
	}
	return nil, errNoKey
}

// HybridEncrypt performs a regular AES-GCM + RSA-OAEP encryption.
// The output byte string is:
//
//	RSA ciphertext length || RSA ciphertext || AES ciphertext
func HybridEncrypt(rnd io.Reader, pubKey *rsa.PublicKey, plaintext, label []byte) ([]byte, error) {
	// Generate a random symmetric key
	sessionKey := make([]byte, sessionKeyBytes)
	if _, err := io.ReadFull(rnd, sessionKey); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}

	aed, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Encrypt symmetric key
	rsaCiphertext, err := rsa.EncryptOAEP(sha256.New(), rnd, pubKey, sessionKey, label)
	if err != nil {
		return nil, err
	}

	// First 2 bytes are RSA ciphertext length, so we can separate
	// all the pieces later.
	ciphertext := make([]byte, 2)
	// #nosec G115
	binary.BigEndian.PutUint16(ciphertext, uint16(len(rsaCiphertext)))
	ciphertext = append(ciphertext, rsaCiphertext...)

	// SessionKey is only used once, so zero nonce is ok
	zeroNonce := make([]byte, aed.NonceSize())

	// Append symmetrically encrypted Secret
	// #nosec G407 -- the session key is single-use, so a zero nonce is safe
	ciphertext = aed.Seal(ciphertext, zeroNonce, plaintext, nil)

	return ciphertext, nil
}

// HybridDecrypt performs a regular AES-GCM + RSA-OAEP decryption.
// The private keys map has a fingerprint of each public key as the map key.
//
// HybridDecrypt only handles RSA-OAEP ciphertexts; use Decrypt to also
// handle the hybrid RSA-OAEP + ML-KEM-768 format.
func HybridDecrypt(rnd io.Reader, privKeys map[string]*rsa.PrivateKey, ciphertext, label []byte) ([]byte, error) {
	keys := make(map[string]*PrivateKey, len(privKeys))
	for fp, k := range privKeys {
		keys[fp] = &PrivateKey{RSA: k}
	}
	secret, err := Decrypt(rnd, keys, ciphertext, label)
	if err != nil {
		return nil, errNoKey
	}
	return secret, nil
}

// singleDecrypt performs a regular AES-GCM + RSA-OAEP decryption.
func singleDecrypt(rnd io.Reader, privKey *rsa.PrivateKey, ciphertext, label []byte) ([]byte, error) {
	if len(ciphertext) < 2 {
		return nil, ErrTooShort
	}
	rsaLen := int(binary.BigEndian.Uint16(ciphertext))
	if len(ciphertext) < rsaLen+2 {
		return nil, ErrTooShort
	}

	rsaCiphertext := ciphertext[2 : rsaLen+2]
	aesCiphertext := ciphertext[rsaLen+2:]

	sessionKey, err := rsa.DecryptOAEP(sha256.New(), rnd, privKey, rsaCiphertext, label)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		return nil, err
	}

	aed, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Key is only used once, so zero nonce is ok
	zeroNonce := make([]byte, aed.NonceSize())

	plaintext, err := aed.Open(nil, zeroNonce, aesCiphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}
