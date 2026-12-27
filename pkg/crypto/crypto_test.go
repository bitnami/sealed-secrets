package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
)

func TestHybridDecryptErrors(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey failed: %v", err)
	}
	privKeys := map[string]*rsa.PrivateKey{"k1": priv}

	for _, tc := range []struct {
		name       string
		ciphertext []byte
	}{
		{"empty", []byte{}},
		{"single-byte", []byte{0x00}},
		{"declared-rsaLen-exceeds-payload", []byte{0x01, 0x00, 0xaa, 0xbb}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := HybridDecrypt(rand.Reader, privKeys, tc.ciphertext, nil)
			if !errors.Is(err, ErrTooShort) {
				t.Errorf("HybridDecrypt(%x) error = %v; want ErrTooShort", tc.ciphertext, err)
			}
		})
	}

	t.Run("undecryptable-but-well-formed", func(t *testing.T) {
		_, err := HybridDecrypt(rand.Reader, privKeys, []byte{0x00, 0x02, 0xaa, 0xbb, 0xcc}, nil)
		if err == nil || errors.Is(err, ErrTooShort) {
			t.Errorf("error = %v; want generic decryption failure", err)
		}
	})

	t.Run("round-trip", func(t *testing.T) {
		ct, err := HybridEncrypt(rand.Reader, &priv.PublicKey, []byte("secret"), nil)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := HybridDecrypt(rand.Reader, privKeys, ct, nil)
		if err != nil || string(pt) != "secret" {
			t.Errorf("got %q, %v", pt, err)
		}
	})
}
