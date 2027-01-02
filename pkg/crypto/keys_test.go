package crypto

import (
	"crypto/rsa"
	"crypto/x509"
	"io"
	mathrand "math/rand"
	"reflect"
	"testing"
	"time"
)

// This is omg-not safe for real crypto use!
func testRand() io.Reader {
	return mathrand.New(mathrand.NewSource(42))
}

func TestSignKey(t *testing.T) {
	rand := testRand()

	key, err := rsa.GenerateKey(rand, 2048)
	if err != nil {
		t.Fatalf("Failed to generate test key: %v", err)
	}

	cert, err := SignKey(rand, key, time.Hour, "mycn")
	if err != nil {
		t.Errorf("signKey() returned error: %v", err)
	}

	if !reflect.DeepEqual(cert.PublicKey, &key.PublicKey) {
		t.Errorf("cert pubkey != original pubkey")
	}
}

func TestSignKeyKeyUsage(t *testing.T) {
	rand := testRand()

	key, err := rsa.GenerateKey(rand, 2048)
	if err != nil {
		t.Fatalf("Failed to generate test key: %v", err)
	}

	cert, err := SignKey(rand, key, time.Hour, "mycn")
	if err != nil {
		t.Fatalf("SignKey() returned error: %v", err)
	}

	if cert.KeyUsage&x509.KeyUsageKeyEncipherment == 0 {
		t.Errorf("cert KeyUsage %v is missing KeyEncipherment", cert.KeyUsage)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Errorf("cert KeyUsage %v is missing CertSign", cert.KeyUsage)
	}
	if cert.KeyUsage&x509.KeyUsageEncipherOnly != 0 && cert.KeyUsage&x509.KeyUsageKeyAgreement == 0 {
		t.Errorf("cert KeyUsage %v sets EncipherOnly without KeyAgreement", cert.KeyUsage)
	}
}
