package crypto

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	"k8s.io/client-go/util/keyutil"
)

var (
	// oidMLKEM768 is id-alg-ml-kem-768, the NIST algorithm identifier for ML-KEM-768 (FIPS 203).
	oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}

	// oidSubjectAltPublicKeyInfo is id-ce-subjectAltPublicKeyInfo from ITU-T X.509 (10/2019),
	// an extension holding an alternative public key of the certificate subject.
	// Sealing certificates use it to carry the ML-KEM-768 encapsulation key.
	oidSubjectAltPublicKeyInfo = asn1.ObjectIdentifier{2, 5, 29, 72}
)

// ErrPrivateKeyNotRSA is returned when a sealing private key is not an RSA key.
var ErrPrivateKeyNotRSA = errors.New("private key is not an RSA key")

// errNotMLKEM768 is returned when parsing a key of another algorithm as an ML-KEM-768 key.
var errNotMLKEM768 = errors.New("not an ML-KEM-768 key")

// PEM block type of the ML-KEM-768 private key: an unencrypted PKCS#8 key.
const pkcs8PEMBlockType = "PRIVATE KEY"

// GeneratePrivateKeyAndCert generates an RSA keypair and signed certificate.
func GeneratePrivateKeyAndCert(keySize int, validFor time.Duration, cn string) (*rsa.PrivateKey, *x509.Certificate, error) {
	key, cert, err := GenerateKeyAndCert(keySize, false, validFor, cn)
	if err != nil {
		return nil, nil, err
	}
	return key.RSA, cert, nil
}

// GenerateKeyAndCert generates a sealing key pair and its self-signed certificate.
// When withMLKEM is true the key pair also gets an ML-KEM-768 key, and its
// certificate carries the ML-KEM-768 encapsulation key.
func GenerateKeyAndCert(keySize int, withMLKEM bool, validFor time.Duration, cn string) (*PrivateKey, *x509.Certificate, error) {
	r := rand.Reader
	rsaKey, err := rsa.GenerateKey(r, keySize)
	if err != nil {
		return nil, nil, err
	}
	key := &PrivateKey{RSA: rsaKey}
	if withMLKEM {
		if key.MLKEM, err = mlkem.GenerateKey768(); err != nil {
			return nil, nil, err
		}
	}
	cert, err := NewCertificate(r, key, time.Now(), validFor, cn)
	if err != nil {
		return nil, nil, err
	}
	return key, cert, nil
}

// SignKey returns a signed certificate.
func SignKey(r io.Reader, key *rsa.PrivateKey, validFor time.Duration, cn string) (*x509.Certificate, error) {
	// TODO: use certificates API to get this signed by the cluster root CA
	// See https://kubernetes.io/docs/tasks/tls/managing-tls-in-a-cluster/

	return SignKeyWithNotBefore(r, key, time.Now(), validFor, cn)
}

// SignKeyWithNotBefore returns a signed certificate with custom notBefore.
func SignKeyWithNotBefore(r io.Reader, key *rsa.PrivateKey, notBefore time.Time, validFor time.Duration, cn string) (*x509.Certificate, error) {
	return NewCertificate(r, &PrivateKey{RSA: key}, notBefore, validFor, cn)
}

// NewCertificate returns a self-signed certificate for the sealing key pair.
// For a key pair with an ML-KEM-768 part, the encapsulation key is added in a
// non-critical subjectAltPublicKeyInfo extension. Clients that do not know
// the extension ignore it and keep using the RSA key alone.
func NewCertificate(r io.Reader, key *PrivateKey, notBefore time.Time, validFor time.Duration, cn string) (*x509.Certificate, error) {
	// TODO: use certificates API to get this signed by the cluster root CA
	// See https://kubernetes.io/docs/tasks/tls/managing-tls-in-a-cluster/

	serialNo, err := rand.Int(r, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}

	cert := x509.Certificate{
		SerialNumber: serialNo,
		KeyUsage:     x509.KeyUsageEncipherOnly,
		NotBefore:    notBefore.UTC(),
		NotAfter:     notBefore.Add(validFor).UTC(),
		Issuer: pkix.Name{
			CommonName: cn,
		},
		Subject: pkix.Name{
			CommonName: cn,
		},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	if key.MLKEM != nil {
		spki, err := marshalMLKEMPublicKey(key.MLKEM.EncapsulationKey())
		if err != nil {
			return nil, err
		}
		cert.ExtraExtensions = []pkix.Extension{{Id: oidSubjectAltPublicKeyInfo, Value: spki}}
	}

	data, err := x509.CreateCertificate(r, &cert, &cert, &key.RSA.PublicKey, key.RSA)
	if err != nil {
		return nil, err
	}

	return x509.ParseCertificate(data)
}

// PublicKeyFromCertificate returns the sealing public key in cert: its RSA
// subject public key and, if the certificate carries one, the ML-KEM-768
// encapsulation key.
func PublicKeyFromCertificate(cert *x509.Certificate) (*PublicKey, error) {
	rsaKey, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected RSA public key but found %v", cert.PublicKey)
	}
	mlkemKey, err := mlkemPublicKeyFromCertificate(cert)
	if err != nil {
		return nil, err
	}
	return &PublicKey{RSA: rsaKey, MLKEM: mlkemKey}, nil
}

// mlkemPublicKeyFromCertificate returns the ML-KEM-768 encapsulation key
// carried by cert, or nil if it has none. Alternative public keys of other
// algorithms are ignored.
func mlkemPublicKeyFromCertificate(cert *x509.Certificate) (*mlkem.EncapsulationKey768, error) {
	var found *mlkem.EncapsulationKey768
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltPublicKeyInfo) {
			continue
		}
		ek, err := parseMLKEMPublicKey(ext.Value)
		if errors.Is(err, errNotMLKEM768) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("invalid ML-KEM-768 key in certificate: %w", err)
		}
		if found != nil {
			return nil, errors.New("certificate carries more than one ML-KEM-768 key")
		}
		found = ek
	}
	return found, nil
}

// MarshalPrivateKeyPEM encodes a sealing key pair as PEM: the RSA key as a
// PKCS#1 "RSA PRIVATE KEY" block followed, if present, by the ML-KEM-768 key
// as a PKCS#8 "PRIVATE KEY" block holding its 64-byte seed.
//
// The RSA block comes first so that tools which only understand RSA keys,
// including earlier releases of the controller and kubeseal, still find it.
func MarshalPrivateKeyPEM(key *PrivateKey) ([]byte, error) {
	out := pem.EncodeToMemory(&pem.Block{Type: keyutil.RSAPrivateKeyBlockType, Bytes: x509.MarshalPKCS1PrivateKey(key.RSA)})
	if key.MLKEM == nil {
		return out, nil
	}
	der, err := marshalMLKEMPrivateKey(key.MLKEM)
	if err != nil {
		return nil, err
	}
	return append(out, pem.EncodeToMemory(&pem.Block{Type: pkcs8PEMBlockType, Bytes: der})...), nil
}

// ParsePrivateKeyPEM parses a sealing key pair from PEM data. The RSA key is
// found the same way as in earlier releases, so RSA-only key files keep
// working. An ML-KEM-768 PKCS#8 block, if present, is added to the key pair.
func ParsePrivateKeyPEM(data []byte) (*PrivateKey, error) {
	key, err := keyutil.ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: found %T", ErrPrivateKeyNotRSA, key)
	}
	privKey := &PrivateKey{RSA: rsaKey}

	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != pkcs8PEMBlockType {
			continue
		}
		dk, err := parseMLKEMPrivateKey(block.Bytes)
		if errors.Is(err, errNotMLKEM768) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if privKey.MLKEM != nil {
			return nil, errors.New("more than one ML-KEM-768 private key found")
		}
		privKey.MLKEM = dk
	}
	return privKey, nil
}

// CheckCertificate verifies that the ML-KEM-768 encapsulation key advertised
// by cert, if any, belongs to key. Otherwise clients would encrypt secrets
// that the key pair cannot decrypt.
func (k *PrivateKey) CheckCertificate(cert *x509.Certificate) error {
	ek, err := mlkemPublicKeyFromCertificate(cert)
	if err != nil || ek == nil {
		return err
	}
	if k.MLKEM == nil {
		return errors.New("certificate carries an ML-KEM-768 key but the private key has none")
	}
	if !bytes.Equal(ek.Bytes(), k.MLKEM.EncapsulationKey().Bytes()) {
		return errors.New("certificate ML-KEM-768 key does not match the private key")
	}
	return nil
}

// subjectPublicKeyInfo is the X.509 SubjectPublicKeyInfo structure.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// oneAsymmetricKey is the PKCS#8 (RFC 5958) private key structure. Trailing
// optional fields are tolerated when parsing.
type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// marshalMLKEMPublicKey encodes ek as a SubjectPublicKeyInfo with the
// id-alg-ml-kem-768 algorithm and absent parameters.
func marshalMLKEMPublicKey(ek *mlkem.EncapsulationKey768) ([]byte, error) {
	b := ek.Bytes()
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidMLKEM768},
		PublicKey: asn1.BitString{Bytes: b, BitLength: 8 * len(b)},
	})
}

// parseMLKEMPublicKey decodes a SubjectPublicKeyInfo. It returns
// errNotMLKEM768 if the key is not an ML-KEM-768 key.
func parseMLKEMPublicKey(der []byte) (*mlkem.EncapsulationKey768, error) {
	var spki subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &spki)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, errors.New("trailing data after public key")
	}
	if !spki.Algorithm.Algorithm.Equal(oidMLKEM768) {
		return nil, errNotMLKEM768
	}
	if len(spki.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("ML-KEM-768 algorithm parameters must be absent")
	}
	if spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, errors.New("ML-KEM-768 public key is not a whole number of bytes")
	}
	return mlkem.NewEncapsulationKey768(spki.PublicKey.Bytes)
}

// marshalMLKEMPrivateKey encodes dk as PKCS#8 using the seed form of the
// ML-KEM-768 private key: [0] IMPLICIT OCTET STRING (SIZE (64)).
func marshalMLKEMPrivateKey(dk *mlkem.DecapsulationKey768) ([]byte, error) {
	seed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: dk.Bytes()})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(oneAsymmetricKey{
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: oidMLKEM768},
		PrivateKey: seed,
	})
}

// parseMLKEMPrivateKey decodes a PKCS#8 private key. It returns
// errNotMLKEM768 if the key is not an ML-KEM-768 key. Only the seed form is
// supported.
func parseMLKEMPrivateKey(der []byte) (*mlkem.DecapsulationKey768, error) {
	var key oneAsymmetricKey
	if _, err := asn1.Unmarshal(der, &key); err != nil || !key.Algorithm.Algorithm.Equal(oidMLKEM768) {
		// Some other kind of key, left to other parsers.
		return nil, errNotMLKEM768
	}
	if len(key.Algorithm.Parameters.FullBytes) != 0 {
		return nil, errors.New("ML-KEM-768 algorithm parameters must be absent")
	}
	var seed asn1.RawValue
	rest, err := asn1.Unmarshal(key.PrivateKey, &seed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 private key: %w", err)
	}
	if len(rest) != 0 || seed.Class != asn1.ClassContextSpecific || seed.Tag != 0 || seed.IsCompound || len(seed.Bytes) != mlkem.SeedSize {
		return nil, errors.New("unsupported ML-KEM-768 private key encoding: only the 64-byte seed form is supported")
	}
	return mlkem.NewDecapsulationKey768(seed.Bytes)
}
