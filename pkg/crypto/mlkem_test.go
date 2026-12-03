package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/util/keyutil"
)

func testKey(t *testing.T, withMLKEM bool) *PrivateKey {
	t.Helper()
	key, _, err := GenerateKeyAndCert(2048, withMLKEM, time.Hour, "testcn")
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key
}

func testKeyMap(t *testing.T, keys ...*PrivateKey) map[string]*PrivateKey {
	t.Helper()
	m := map[string]*PrivateKey{}
	for _, k := range keys {
		fp, err := k.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		m[fp] = k
	}
	return m
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	label := []byte("myns/myname")
	plaintexts := [][]byte{{}, []byte("hunter2"), bytes.Repeat([]byte{0xa5}, 100000)}

	for _, withMLKEM := range []bool{false, true} {
		key := testKey(t, withMLKEM)
		keys := testKeyMap(t, key)
		for _, plaintext := range plaintexts {
			ciphertext, err := Encrypt(rand.Reader, key.Public(), plaintext, label)
			if err != nil {
				t.Fatalf("mlkem=%v: Encrypt: %v", withMLKEM, err)
			}
			if got := isVersionedEnvelope(ciphertext); got != withMLKEM {
				t.Errorf("mlkem=%v: versioned envelope = %v", withMLKEM, got)
			}
			got, err := Decrypt(rand.Reader, keys, ciphertext, label)
			if err != nil {
				t.Fatalf("mlkem=%v: Decrypt: %v", withMLKEM, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Errorf("mlkem=%v: got %d bytes, want %d bytes", withMLKEM, len(got), len(plaintext))
			}
		}
	}
}

func TestMLKEMHybridEnvelopeLayout(t *testing.T) {
	key := testKey(t, true)
	plaintext := []byte("hunter2")

	ciphertext, err := Encrypt(rand.Reader, key.Public(), plaintext, nil)
	if err != nil {
		t.Fatal(err)
	}

	if got, want := ciphertext[:envelopeMarkerSize], []byte{0x00, 0x00, 0x02}; !bytes.Equal(got, want) {
		t.Errorf("header = %x, want %x", got, want)
	}
	rsaLen := int(binary.BigEndian.Uint16(ciphertext[envelopeMarkerSize:]))
	if rsaLen != key.RSA.Size() {
		t.Errorf("RSA ciphertext length = %d, want %d", rsaLen, key.RSA.Size())
	}
	const gcmTagSize = 16
	if got, want := len(ciphertext), envelopeMarkerSize+2+rsaLen+mlkem.CiphertextSize768+len(plaintext)+gcmTagSize; got != want {
		t.Errorf("ciphertext length = %d, want %d", got, want)
	}
}

// TestMLKEMKeyDecryptsRSAOnlyCiphertexts checks that hybrid key pairs keep
// decrypting RSA-OAEP ciphertexts, such as those produced by kubeseal
// releases that ignore the ML-KEM-768 key in the certificate.
func TestMLKEMKeyDecryptsRSAOnlyCiphertexts(t *testing.T) {
	key := testKey(t, true)
	label := []byte("myns/myname")

	ciphertext, err := HybridEncrypt(rand.Reader, &key.RSA.PublicKey, []byte("hunter2"), label)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(rand.Reader, testKeyMap(t, key), ciphertext, label)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hunter2" {
		t.Errorf("got %q, want %q", got, "hunter2")
	}
}

func TestMLKEMHybridDecryptRequiresMatchingKeys(t *testing.T) {
	key := testKey(t, true)
	label := []byte("myns/myname")
	ciphertext, err := Encrypt(rand.Reader, key.Public(), []byte("hunter2"), label)
	if err != nil {
		t.Fatal(err)
	}

	otherMLKEM, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}

	for name, keys := range map[string]map[string]*PrivateKey{
		"RSA part only":        testKeyMap(t, &PrivateKey{RSA: key.RSA}),
		"different ML-KEM key": testKeyMap(t, &PrivateKey{RSA: key.RSA, MLKEM: otherMLKEM}),
		"different key pair":   testKeyMap(t, testKey(t, true)),
		"no keys":              {},
		"different RSA key":    testKeyMap(t, &PrivateKey{RSA: testKey(t, false).RSA, MLKEM: key.MLKEM}),
	} {
		if _, err := Decrypt(rand.Reader, keys, ciphertext, label); err == nil {
			t.Errorf("%s: Decrypt succeeded, want error", name)
		}
	}

	if _, err := Decrypt(rand.Reader, testKeyMap(t, key), ciphertext, []byte("otherns/myname")); err == nil {
		t.Errorf("Decrypt with another label succeeded, want error")
	}

	// The RSA-only API never takes the RSA-only path for a hybrid ciphertext.
	if _, err := HybridDecrypt(rand.Reader, map[string]*rsa.PrivateKey{"k": key.RSA}, ciphertext, label); err == nil {
		t.Errorf("HybridDecrypt succeeded, want error")
	}
}

func TestMLKEMHybridEnvelopeIsAuthenticated(t *testing.T) {
	key := testKey(t, true)
	keys := testKeyMap(t, key)
	label := []byte("myns/myname")
	ciphertext, err := Encrypt(rand.Reader, key.Public(), []byte("hunter2"), label)
	if err != nil {
		t.Fatal(err)
	}
	rsaStart := envelopeMarkerSize + 2
	mlkemStart := rsaStart + key.RSA.Size()
	aesStart := mlkemStart + mlkem.CiphertextSize768

	for name, tamper := range map[string]func(b []byte){
		"marker":                func(b []byte) { b[1] = 0x01 },
		"version downgrade":     func(b []byte) { b[2] = 0x01 },
		"unknown version":       func(b []byte) { b[2] = 0x03 },
		"RSA ciphertext length": func(b []byte) { b[envelopeMarkerSize+1] ^= 0x01 },
		"RSA ciphertext":        func(b []byte) { b[rsaStart+10] ^= 0x01 },
		"ML-KEM ciphertext":     func(b []byte) { b[mlkemStart+10] ^= 0x01 },
		"AES ciphertext":        func(b []byte) { b[aesStart] ^= 0x01 },
		"GCM tag":               func(b []byte) { b[len(b)-1] ^= 0x01 },
	} {
		tampered := bytes.Clone(ciphertext)
		tamper(tampered)
		if _, err := Decrypt(rand.Reader, keys, tampered, label); err == nil {
			t.Errorf("%s: Decrypt of tampered ciphertext succeeded, want error", name)
		}
	}

	for _, n := range []int{0, 1, 2, envelopeMarkerSize, rsaStart, mlkemStart, aesStart, len(ciphertext) - 1} {
		if _, err := Decrypt(rand.Reader, keys, ciphertext[:n], label); err == nil {
			t.Errorf("Decrypt of ciphertext truncated to %d bytes succeeded, want error", n)
		}
	}
}

// TestMLKEMHybridEnvelopeCannotBeDowngraded strips the versioned envelope
// marker, which leaves bytes shaped like an RSA-OAEP ciphertext. The RSA-OAEP
// secret on its own must not decrypt them.
func TestMLKEMHybridEnvelopeCannotBeDowngraded(t *testing.T) {
	key := testKey(t, true)
	label := []byte("myns/myname")
	ciphertext, err := Encrypt(rand.Reader, key.Public(), []byte("hunter2"), label)
	if err != nil {
		t.Fatal(err)
	}

	stripped := ciphertext[envelopeMarkerSize:]
	if isVersionedEnvelope(stripped) {
		t.Fatal("stripped ciphertext still looks versioned")
	}
	if _, err := Decrypt(rand.Reader, testKeyMap(t, key), stripped, label); err == nil {
		t.Errorf("Decrypt of downgraded ciphertext succeeded, want error")
	}
}

// TestMLKEMHybridResistsRSAOnlyAttacker plays an attacker that can break RSA,
// for example with a quantum computer. They can recover the RSA-OAEP secret
// and re-encrypt it at will. Without the ML-KEM-768 shared secret they can
// neither decrypt the secret nor move it to another namespace or name.
func TestMLKEMHybridResistsRSAOnlyAttacker(t *testing.T) {
	key := testKey(t, true)
	keys := testKeyMap(t, key)
	label := []byte("myns/myname")
	ciphertext, err := Encrypt(rand.Reader, key.Public(), []byte("hunter2"), label)
	if err != nil {
		t.Fatal(err)
	}
	env, err := parseMLKEMHybridEnvelope(ciphertext)
	if err != nil {
		t.Fatal(err)
	}

	// The test uses the private key to stand in for breaking RSA.
	rsaSecret, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key.RSA, env.rsaCiphertext, label)
	if err != nil {
		t.Fatal(err)
	}

	// The RSA secret alone does not give the AES key.
	aead, err := hybridAEAD(rsaSecret, make([]byte, mlkem.SharedKeySize), key.Public(), label, env.rsaCiphertext, env.mlkemCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aead.Open(nil, make([]byte, aead.NonceSize()), env.aesCiphertext, env.header); err == nil {
		t.Errorf("decryption without the ML-KEM shared secret succeeded")
	}

	// Re-encrypting the RSA secret, for another scope or the same one, and
	// splicing it into the envelope does not produce a valid ciphertext.
	for _, newLabel := range [][]byte{[]byte("attackerns/myname"), label} {
		rsaCiphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.RSA.PublicKey, rsaSecret, newLabel)
		if err != nil {
			t.Fatal(err)
		}
		forged := []byte{0x00, 0x00, envelopeVersionMLKEM768}
		forged = binary.BigEndian.AppendUint16(forged, uint16(len(rsaCiphertext)))
		forged = append(forged, rsaCiphertext...)
		forged = append(forged, env.mlkemCiphertext...)
		forged = append(forged, env.aesCiphertext...)
		if _, err := Decrypt(rand.Reader, keys, forged, newLabel); err == nil {
			t.Errorf("label %q: forged ciphertext decrypted", newLabel)
		}
	}
}

// TestGoldenCiphertexts decrypts ciphertexts produced by this implementation
// with a test-only key pair, so that the formats cannot change by accident.
func TestGoldenCiphertexts(t *testing.T) {
	keyPEM, err := os.ReadFile("testdata/golden-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if key.MLKEM == nil {
		t.Fatal("golden key has no ML-KEM-768 part")
	}
	keys := testKeyMap(t, key)

	for _, tc := range []struct {
		file      string
		versioned bool
	}{
		{"testdata/golden-rsa-oaep.b64", false},
		{"testdata/golden-mlkem768-hybrid.b64", true},
	} {
		b64, err := os.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
		if err != nil {
			t.Fatal(err)
		}
		if got := isVersionedEnvelope(ciphertext); got != tc.versioned {
			t.Errorf("%s: versioned envelope = %v, want %v", tc.file, got, tc.versioned)
		}
		got, err := Decrypt(rand.Reader, keys, ciphertext, []byte("golden-ns/golden-name"))
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if want := "sealed-secrets golden vector"; string(got) != want {
			t.Errorf("%s: got %q, want %q", tc.file, got, want)
		}
	}
}

func TestPrivateKeyPEMRoundTrip(t *testing.T) {
	for _, withMLKEM := range []bool{false, true} {
		key := testKey(t, withMLKEM)
		b, err := MarshalPrivateKeyPEM(key)
		if err != nil {
			t.Fatal(err)
		}

		got, err := ParsePrivateKeyPEM(b)
		if err != nil {
			t.Fatalf("mlkem=%v: %v", withMLKEM, err)
		}
		if !got.RSA.Equal(key.RSA) {
			t.Errorf("mlkem=%v: RSA key mismatch", withMLKEM)
		}
		if (got.MLKEM != nil) != withMLKEM {
			t.Errorf("mlkem=%v: parsed ML-KEM key present = %v", withMLKEM, got.MLKEM != nil)
		}
		if withMLKEM && !bytes.Equal(got.MLKEM.Bytes(), key.MLKEM.Bytes()) {
			t.Errorf("ML-KEM-768 key mismatch")
		}

		// Earlier releases read tls.key with keyutil.ParsePrivateKeyPEM. They
		// must still find the RSA key next to the ML-KEM-768 one.
		legacy, err := keyutil.ParsePrivateKeyPEM(b)
		if err != nil {
			t.Fatalf("mlkem=%v: keyutil.ParsePrivateKeyPEM: %v", withMLKEM, err)
		}
		if rsaKey, ok := legacy.(*rsa.PrivateKey); !ok || !rsaKey.Equal(key.RSA) {
			t.Errorf("mlkem=%v: keyutil.ParsePrivateKeyPEM did not return the RSA key", withMLKEM)
		}
	}
}

func TestParsePrivateKeyPEMWithPKCS8RSAKey(t *testing.T) {
	key := testKey(t, true)
	rsaDER, err := x509.MarshalPKCS8PrivateKey(key.RSA)
	if err != nil {
		t.Fatal(err)
	}
	mlkemDER, err := marshalMLKEMPrivateKey(key.MLKEM)
	if err != nil {
		t.Fatal(err)
	}
	b := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rsaDER})
	b = append(b, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mlkemDER})...)

	got, err := ParsePrivateKeyPEM(b)
	if err != nil {
		t.Fatal(err)
	}
	if !got.RSA.Equal(key.RSA) || got.MLKEM == nil || !bytes.Equal(got.MLKEM.Bytes(), key.MLKEM.Bytes()) {
		t.Errorf("parsed key pair does not match")
	}
}

func TestParsePrivateKeyPEMErrors(t *testing.T) {
	key := testKey(t, true)
	b, err := MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	mlkemBlock := b[bytes.Index(b, []byte("-----BEGIN PRIVATE KEY-----")):]
	if _, err := ParsePrivateKeyPEM(append(bytes.Clone(b), mlkemBlock...)); err == nil {
		t.Errorf("two ML-KEM-768 keys: got no error")
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM, err := keyutil.MarshalPrivateKeyToPEM(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyPEM(ecPEM); !errors.Is(err, ErrPrivateKeyNotRSA) {
		t.Errorf("EC key: got %v, want %v", err, ErrPrivateKeyNotRSA)
	}

	// The expanded-key form of an ML-KEM-768 private key is not supported.
	expanded, err := asn1.Marshal(make([]byte, 2400))
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(oneAsymmetricKey{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLKEM768}, PrivateKey: expanded})
	if err != nil {
		t.Fatal(err)
	}
	rsaOnly, err := MarshalPrivateKeyPEM(&PrivateKey{RSA: key.RSA})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKeyPEM(append(rsaOnly, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)); err == nil {
		t.Errorf("expanded ML-KEM-768 key: got no error")
	}
}

func TestCertificateCarriesMLKEMKey(t *testing.T) {
	key, cert, err := GenerateKeyAndCert(2048, true, time.Hour, "testcn")
	if err != nil {
		t.Fatal(err)
	}

	pub, err := PublicKeyFromCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.RSA.Equal(&key.RSA.PublicKey) {
		t.Errorf("RSA public key mismatch")
	}
	if pub.MLKEM == nil || !bytes.Equal(pub.MLKEM.Bytes(), key.MLKEM.EncapsulationKey().Bytes()) {
		t.Errorf("ML-KEM-768 public key mismatch")
	}

	// The extension must not be critical, so that clients that do not know it
	// still accept the certificate.
	var found int
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSubjectAltPublicKeyInfo) {
			found++
			if ext.Critical {
				t.Errorf("subjectAltPublicKeyInfo extension is critical")
			}
		}
	}
	if found != 1 {
		t.Errorf("found %d subjectAltPublicKeyInfo extensions, want 1", found)
	}

	if err := key.CheckCertificate(cert); err != nil {
		t.Errorf("CheckCertificate: %v", err)
	}
	if err := testKey(t, true).CheckCertificate(cert); err == nil {
		t.Errorf("CheckCertificate with another ML-KEM-768 key: got no error")
	}
	if err := (&PrivateKey{RSA: key.RSA}).CheckCertificate(cert); err == nil {
		t.Errorf("CheckCertificate without an ML-KEM-768 key: got no error")
	}

	// Certificates of RSA-only keys carry no ML-KEM-768 key. A hybrid private
	// key with such a certificate is fine: clients just seal with RSA-OAEP.
	_, rsaCert, err := GenerateKeyAndCert(2048, false, time.Hour, "testcn")
	if err != nil {
		t.Fatal(err)
	}
	if pub, err := PublicKeyFromCertificate(rsaCert); err != nil || pub.MLKEM != nil {
		t.Errorf("RSA-only certificate: got ML-KEM key %v, error %v", pub.MLKEM, err)
	}
	if err := key.CheckCertificate(rsaCert); err != nil {
		t.Errorf("CheckCertificate with an RSA-only certificate: %v", err)
	}
}

func TestCertificateAlternativePublicKeys(t *testing.T) {
	rsaKey := testKey(t, false).RSA
	newCert := func(spki []byte) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber:    big.NewInt(1),
			NotBefore:       time.Now(),
			NotAfter:        time.Now().Add(time.Hour),
			ExtraExtensions: []pkix.Extension{{Id: oidSubjectAltPublicKeyInfo, Value: spki}},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	// Alternative keys of other algorithms are not ML-KEM keys and are ignored.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	if pub, err := PublicKeyFromCertificate(newCert(edSPKI)); err != nil || pub.MLKEM != nil {
		t.Errorf("Ed25519 alternative key: got ML-KEM key %v, error %v", pub.MLKEM, err)
	}

	// A malformed ML-KEM-768 key is an error rather than silently ignored.
	badSPKI, err := asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLKEM768},
		PublicKey: asn1.BitString{Bytes: []byte{1, 2, 3}, BitLength: 24},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PublicKeyFromCertificate(newCert(badSPKI)); err == nil {
		t.Errorf("malformed ML-KEM-768 key: got no error")
	}
}
