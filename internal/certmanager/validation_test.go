package certmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"goveto-edge/internal/node"
	"goveto-edge/internal/storage/gen/model"
)

func TestCertificateRetryDelayUsesMinuteScale(t *testing.T) {
	if got := certificateRetryDelay(1); got != 2*time.Minute {
		t.Fatalf("first retry delay = %s", got)
	}
	if got := certificateRetryDelay(4); got != 16*time.Minute {
		t.Fatalf("fourth retry delay = %s", got)
	}
}

func TestParseRevocationReason(t *testing.T) {
	for input, want := range map[string]int{
		"key_compromise": 1,
		"SUPERSEDED":     4,
		"unspecified":    0,
	} {
		got, err := ParseRevocationReason(input)
		if err != nil || got != want {
			t.Fatalf("ParseRevocationReason(%q) = %d, %v, want %d", input, got, err, want)
		}
	}
	if _, err := ParseRevocationReason("delete_it"); err == nil {
		t.Fatal("invalid revocation reason was accepted")
	}
}

func TestValidateMaterialAndWildcardCoverage(t *testing.T) {
	now := time.Now().UTC()
	certificatePEM, privateKeyPEM := testCertificate(t, now, []string{"example.com", "*.example.com"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	material, err := ValidateMaterial(certificatePEM, privateKeyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	if material.Fingerprint == "" || material.ExpiresAt.Before(now) {
		t.Fatalf("unexpected material: %#v", material)
	}
	if err = CoversDomains(material.Domains, []string{"example.com", "www.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err = CoversDomains(material.Domains, []string{"deep.www.example.com"}); err == nil {
		t.Fatal("wildcard unexpectedly covered more than one label")
	}
}

func TestSelfSignedServerCertificate(t *testing.T) {
	now := time.Now().UTC()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(15), Subject: pkix.Name{CommonName: "edge.example.test"},
		DNSNames: []string{"edge.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	sign := func() []byte {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	encode := func(der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	der := sign()
	cert := encode(der)
	material, err := ValidateMaterial(cert, keyPEM, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = CoversDomains(material.Domains, template.DNSNames); err != nil {
		t.Fatal(err)
	}
	if _, err = validateMaterial(cert, keyPEM, now, false); err == nil {
		t.Fatal("ACME accepted a self-signed leaf")
	}
	if _, err = ValidateMaterial(cert, keyPEM, now.Add(2*time.Hour)); err == nil {
		t.Fatal("accepted expired leaf")
	}
	_, otherKey := testCertificate(t, now, template.DNSNames, template.ExtKeyUsage)
	if _, err = ValidateMaterial(cert, otherKey, now); err == nil {
		t.Fatal("accepted mismatched key")
	}
	der[len(der)-1] ^= 1
	if _, err = ValidateMaterial(encode(der), keyPEM, now); err == nil {
		t.Fatal("accepted a corrupted self-signature")
	}
	template.DNSNames = nil
	if _, err = ValidateMaterial(encode(sign()), keyPEM, now); err == nil {
		t.Fatal("accepted self-signed leaf without DNS SAN")
	}
}

func TestManualUploadUnknownIssuer(t *testing.T) {
	now := time.Now().UTC()
	chain, key := testCertificate(t, now, []string{"api.noy.asia"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	leaf, root := pem.Decode([]byte(chain))
	leafPEM := string(pem.EncodeToMemory(leaf))
	if _, err := ValidateMaterial(leafPEM, key, now); err != nil {
		t.Fatalf("manual upload without issuer: %v", err)
	}
	if _, err := validateMaterial(leafPEM, key, now, false); err == nil {
		t.Fatal("ACME accepted an unknown issuer")
	}
	if _, err := ValidateMaterial(leafPEM, key, now.Add(25*time.Hour)); err == nil {
		t.Fatal("accepted expired leaf with unknown issuer")
	}
	leaf.Bytes[len(leaf.Bytes)-1] ^= 1
	if _, err := ValidateMaterial(string(pem.EncodeToMemory(leaf))+string(root), key, now); err == nil {
		t.Fatal("ignored invalid signature despite supplied issuer")
	}
}

func TestManualUploadWithoutPrivateRoot(t *testing.T) {
	now := time.Now().UTC()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(101), Subject: pkix.Name{CommonName: "Private Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	chain, key := testCertificateWithIssuer(t, now, []string{"api.noy.asia"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, root, rootKey)
	if _, err := ValidateMaterial(chain, key, now); err != nil {
		t.Fatalf("manual upload with intermediate but no root: %v", err)
	}
	if _, err := validateMaterial(chain, key, now, false); err == nil {
		t.Fatal("ACME accepted a chain ending at an unknown intermediate")
	}
}

func TestValidateMaterialRejectsClientOnlyCertificate(t *testing.T) {
	now := time.Now().UTC()
	certificatePEM, privateKeyPEM := testCertificate(t, now, []string{"example.com"}, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if _, err := ValidateMaterial(certificatePEM, privateKeyPEM, now); err == nil {
		t.Fatal("client-only certificate was accepted")
	}
}

func TestPrivateKeyEnvelopeIsScoped(t *testing.T) {
	cipher, err := node.NewCredentialCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := EncryptPrivateKey(cipher, "cluster-a", "cert-a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	certificate := &model.Certificate{Id: "cert-a", ClusterId: "cluster-a", PrivateKeyEncrypted: encrypted}
	plain, err := DecryptPrivateKey(cipher, certificate)
	if err != nil || plain != "secret" {
		t.Fatalf("plain=%q err=%v", plain, err)
	}
	certificate.ClusterId = "cluster-b"
	if _, err = DecryptPrivateKey(cipher, certificate); err == nil {
		t.Fatal("ciphertext decrypted in another cluster scope")
	}
}

func TestRewrapPrivateKeyUpgradesLegacyEnvelope(t *testing.T) {
	oldKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	oldCipher, err := node.NewCredentialCipher(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := EncryptPrivateKey(oldCipher, "cluster-a", "cert-a", "secret")
	if err != nil {
		t.Fatal(err)
	}
	legacy := legacyPrivateKeyEnvelope + strings.TrimPrefix(encrypted, "enc:v2:"+oldCipher.KeyID()+":")
	rotated, err := node.NewCredentialCipherKeyring(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &model.Certificate{Id: "cert-a", ClusterId: "cluster-a", PrivateKeyEncrypted: legacy}
	rewrapped, changed, err := RewrapPrivateKey(rotated, certificate)
	if err != nil || !changed || !rotated.IsCurrent(rewrapped) {
		t.Fatalf("RewrapPrivateKey() = %q, %v, %v", rewrapped, changed, err)
	}
	certificate.PrivateKeyEncrypted = rewrapped
	plain, err := DecryptPrivateKey(rotated, certificate)
	if err != nil || plain != "secret" {
		t.Fatalf("DecryptPrivateKey() = %q, %v", plain, err)
	}
}

func testCertificate(t *testing.T, now time.Time, domains []string, usages []x509.ExtKeyUsage) (string, string) {
	t.Helper()
	return testCertificateWithIssuer(t, now, domains, usages, nil, nil)
}

func testCertificateWithIssuer(t *testing.T, now time.Time, domains []string, usages []x509.ExtKeyUsage, parent *x509.Certificate, signer *ecdsa.PrivateKey) (string, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent == nil {
		parent, signer = caTemplate, caKey
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, parent, caKey.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains,
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})...)
	return string(chain), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func TestSiteCertificateCoverage(t *testing.T) {
	now := time.Now()
	expiry := now.Add(time.Hour)
	pem := "issued"
	root := model.Certificate{Id: "root", CertPem: &pem, ExpiresAt: &expiry, DomainsJson: EncodeDomains([]string{"noy.asia"})}
	multi := model.Certificate{Id: "multi", CertPem: &pem, ExpiresAt: &expiry, DomainsJson: EncodeDomains([]string{"www.noy.asia", "api.noy.asia", "*.cdn.noy.asia"})}
	domains := []string{"api.noy.asia", "noy.asia", "img.cdn.noy.asia"}
	for _, certs := range [][]model.Certificate{{root, multi}, {multi, root}} {
		if err := ValidateSiteCertificates(certs, domains, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := ValidateSiteCertificates([]model.Certificate{root, multi}, append(domains, "deep.img.cdn.noy.asia"), now); err == nil || !strings.Contains(err.Error(), "deep.img.cdn.noy.asia") {
		t.Fatalf("missing domain: %v", err)
	}
	if err := validateReplacementCoverage([]string{"noy.asia"}, []model.Certificate{multi}, domains, now); err != nil {
		t.Fatal(err)
	}
	if err := validateReplacementCoverage([]string{"www.noy.asia"}, []model.Certificate{multi}, domains, now); err == nil {
		t.Fatal("replacement dropped the apex")
	}
	for _, condition := range []string{"expired", "revoked", "pending"} {
		t.Run(condition, func(t *testing.T) {
			other := multi
			switch condition {
			case "expired":
				other.ExpiresAt = &now
			case "revoked":
				other.Status = model.CertificateStatusREVOKED
			case "pending":
				other.CertPem = nil
			}
			if err := ValidateSiteCertificates([]model.Certificate{root, other}, domains, now); err == nil {
				t.Fatal("accepted unusable certificate")
			}
			if err := validateReplacementCoverage([]string{"noy.asia"}, []model.Certificate{other}, domains, now); err == nil {
				t.Fatal("relied on unusable certificate")
			}
		})
	}
}
