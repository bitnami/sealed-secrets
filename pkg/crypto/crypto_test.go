package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestHybridDecryptNilKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Failed to generate RSA key: %v", err)
	}

	const secret = "secret-value"
	label := []byte("ns/name")
	ciphertext, err := HybridEncrypt(rand.Reader, &key.PublicKey, []byte(secret), label)
	if err != nil {
		t.Fatalf("HybridEncrypt failed: %v", err)
	}

	if _, err := HybridDecrypt(rand.Reader, map[string]*rsa.PrivateKey{"nil": nil}, ciphertext, label); err == nil {
		t.Error("expected an error when the only key is nil")
	}

	// map order is random, so try often enough to meet the nil key first
	keys := map[string]*rsa.PrivateKey{"nil": nil, "valid": key}
	for i := 0; i < 20; i++ {
		plaintext, err := HybridDecrypt(rand.Reader, keys, ciphertext, label)
		if err != nil {
			t.Fatalf("HybridDecrypt failed: %v", err)
		}
		if string(plaintext) != secret {
			t.Fatalf("got %q, want %q", plaintext, secret)
		}
	}
}
