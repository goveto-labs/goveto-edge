package sites

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/testutil"
)

func TestSiteClusterGuardReturnsNotFound(t *testing.T) {
	for _, site := range []*model.Site{nil, {ClusterId: "cluster-2"}} {
		err := requireSiteInCluster(site, "cluster-1")
		var httpError *echo.HTTPError
		if !errors.As(err, &httpError) || httpError.Code != http.StatusNotFound {
			t.Fatalf("site %#v error = %#v, want HTTP 404", site, err)
		}
	}
	if err := requireSiteInCluster(&model.Site{ClusterId: "cluster-1"}, "cluster-1"); err != nil {
		t.Fatalf("matching site rejected: %v", err)
	}
}

func TestPrepareCloneBundleDropsDomainBoundTLS(t *testing.T) {
	bundle := siteBundle{
		Name: "source", Domains: []string{"source.example.com"}, CertificateIDs: []string{"certificate-id"},
		Listener: edgeprotocol.ListenerConfig{
			RedirectHTTPToHTTPS: true, HTTPSEnabled: true, HTTP2Enabled: true, HTTP3Enabled: true,
			HSTSEnabled: true, HSTSPreload: true, HSTSIncludeSubdomains: true, HSTSMaxAge: 31536000, OCSPStaplingEnabled: true,
		},
	}
	clone := prepareCloneBundle(bundle, cloneRequest{Name: " copied ", Domains: []string{"copy.example.com"}})
	if clone.Name != "copied" || len(clone.CertificateIDs) != 0 {
		t.Fatalf("clone retained source identity or certificates: %#v", clone)
	}
	if !clone.Listener.HTTPEnabled || clone.Listener.HTTPPort != 80 {
		t.Fatalf("clone did not retain a reachable HTTP listener: %#v", clone.Listener)
	}
	if clone.Listener.RedirectHTTPToHTTPS || clone.Listener.HTTPSEnabled || clone.Listener.HTTP2Enabled || clone.Listener.HTTP3Enabled || clone.Listener.HSTSEnabled || clone.Listener.HSTSPreload || clone.Listener.OCSPStaplingEnabled {
		t.Fatalf("clone retained TLS settings without a matching certificate: %#v", clone.Listener)
	}
}

func TestCreateSiteBundleRejectsInvalidStatusBeforeDatabaseWrite(t *testing.T) {
	bundle := validManagementBundle()
	bundle.Status = model.SiteStatus("DELETED")
	_, err := createSiteBundle(context.Background(), nil, nil, "cluster", "creator", bundle)
	if err == nil || !strings.Contains(err.Error(), "invalid site status") {
		t.Fatalf("invalid status error = %v", err)
	}
}

func TestCreateSiteBundleRejectsNegativeOriginPriorityBeforeDatabaseWrite(t *testing.T) {
	bundle := validManagementBundle()
	bundle.Origins[0].Priority = -1
	_, err := createSiteBundle(context.Background(), nil, nil, "cluster", "creator", bundle)
	if err == nil || !strings.Contains(err.Error(), "priority") {
		t.Fatalf("negative priority error = %v", err)
	}
}

func TestCreateSiteBundleRejectsInvalidHostHeaderBeforeDatabaseWrite(t *testing.T) {
	bundle := validManagementBundle()
	bundle.Origins[0].HostHeader = "origin.example.com\r\nX-Injected: true"
	_, err := createSiteBundle(context.Background(), nil, nil, "cluster", "creator", bundle)
	if err == nil || !strings.Contains(err.Error(), "host_header") {
		t.Fatalf("invalid host_header error = %v", err)
	}
}

func TestCreateSiteBundleRejectsInvalidImportedPolicyBeforeDatabaseWrite(t *testing.T) {
	bundle := validManagementBundle()
	bundle.Cache = json.RawMessage(`{"ttl":{"default_seconds":-1}}`)
	_, err := createSiteBundle(context.Background(), nil, nil, "cluster", "creator", bundle)
	if err == nil || !strings.Contains(err.Error(), "invalid cache policy") {
		t.Fatalf("invalid cache policy error = %v", err)
	}

	bundle = validManagementBundle()
	bundle.WAF = json.RawMessage(`{"enabled":true,"rule_sets":[{"id":"bad","enabled":true,"rules":[{"id":"bad-rule","enabled":true,"type":"MATCH","conditions":{"operator":"AND","groups":[{"id":"bad-group","operator":"AND","conditions":[{"id":"bad-condition","field":"PATH","operator":"REGEX","value":"["}]}]},"action":{"type":"BLOCK"}}]}]}`)
	_, err = createSiteBundle(context.Background(), nil, nil, "cluster", "creator", bundle)
	if err == nil || !strings.Contains(err.Error(), "invalid WAF policy") {
		t.Fatalf("invalid WAF policy error = %v", err)
	}
}

func TestRedactedSiteBundleHidesMTLSAndStaysImportable(t *testing.T) {
	bundle := validManagementBundle()
	bundle.OriginPolicy.Transport.TLSClientCertificatePEM = "certificate"
	bundle.OriginPolicy.Transport.TLSClientPrivateKeyPEM = "private key"

	encoded, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var stored siteBundle
	if err = json.Unmarshal(encoded, &stored); err != nil {
		t.Fatal(err)
	}
	stored = redactBundleOriginPolicy(stored)

	redacted, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(redacted), "private key") || strings.Contains(string(redacted), `"certificate"`) {
		t.Fatal("redacted bundle still contains mTLS credential material")
	}

	var reimport siteBundle
	if err = json.Unmarshal(redacted, &reimport); err != nil {
		t.Fatal(err)
	}
	if _, err = normalizeAndValidateOriginPolicy(reimport.OriginPolicy); err != nil {
		t.Fatalf("redacted bundle is not re-importable: %v", err)
	}
}

func TestNormalizeAndValidateOriginPolicyRejectsInvalidConfig(t *testing.T) {
	policy := edgeprotocol.DefaultOriginPolicy()
	policy.Transport.MTLSConfigured = true
	if _, err := normalizeAndValidateOriginPolicy(policy); err == nil || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("mtls_configured without credentials error = %v", err)
	}

	policy = edgeprotocol.DefaultOriginPolicy()
	policy.TimeoutMS = -1
	if _, err := normalizeAndValidateOriginPolicy(policy); err == nil {
		t.Fatal("negative timeout was accepted")
	}

	policy = edgeprotocol.DefaultOriginPolicy()
	policy.Transport.TLSClientCertificatePEM = "certificate"
	policy.Transport.TLSClientPrivateKeyPEM = "private key"
	normalized, err := normalizeAndValidateOriginPolicy(policy)
	if err != nil || normalized.Transport.TLSClientPrivateKeyPEM != "private key" {
		t.Fatalf("valid mTLS policy rejected or mutated: %v", err)
	}
}

func TestTemplateStoreFlowRedactsMTLSBeforeValidation(t *testing.T) {
	// Mirrors createTemplate's site_id branch: the loaded bundle keeps no mTLS
	// credential in the stored template, and the redacted policy still passes
	// the same validation every bundle import goes through.
	bundle := validManagementBundle()
	bundle.OriginPolicy.Transport.TLSClientCertificatePEM = "certificate"
	bundle.OriginPolicy.Transport.TLSClientPrivateKeyPEM = "private key"
	bundle = redactBundleOriginPolicy(bundle)
	encoded, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private key") {
		t.Fatal("stored template config contains the mTLS private key")
	}
	if _, err = normalizeAndValidateOriginPolicy(bundle.OriginPolicy); err != nil {
		t.Fatalf("stored template config fails origin policy validation: %v", err)
	}
}

func validManagementBundle() siteBundle {
	return siteBundle{
		Name: "site", Domains: []string{"site.example.com"},
		Origins:      []originInput{{Protocol: model.OriginProtocolHTTP, Address: "origin.example.com:80", Weight: 1}},
		OriginPolicy: edgeprotocol.DefaultOriginPolicy(),
	}
}

func TestNormalizeOriginAddressPolicy(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "100.100.100.200:80", "127.0.0.1", "[::ffff:127.0.0.1]:80", "::1", "fd00:ec2::254", "localhost:8080", "example.org:65536", "unix/path:80", "{host}:443"} {
		if _, err := normalizeOrigin(model.OriginProtocolHTTP, host); err == nil {
			t.Errorf("accepted %q", host)
		}
	}
	for _, host := range []string{"10.0.0.1", "fc00::1", "192.168.3.2:8080", "8.8.8.8", "[2606:4700:4700::1111]:443", "origin.example.com:8443"} {
		if _, err := normalizeOrigin(model.OriginProtocolHTTPS, host); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestTemplateInputConfigDoesNotPersistOriginKey(t *testing.T) {
	db := testutil.Database(t)
	id := testutil.Cluster(t, db)
	bundle := validManagementBundle()
	bundle.OriginPolicy.Transport.TLSClientPrivateKeyPEM = "private-test-key"
	bundle.OriginPolicy.Transport.TLSClientCertificatePEM = "test-certificate"
	data, err := json.Marshal(templateInput{Name: "test", Config: &bundle})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(data))
	req.Header.Set("Content-Type", "application/json")
	c := echo.New().NewContext(req, httptest.NewRecorder())
	c.SetPathValues(echo.PathValues{{Name: "cluster_id", Value: id}})
	if err := createTemplate(db, nil)(c); err != nil {
		t.Fatal(err)
	}
	row, err := db.SiteTemplate.Query().First(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row.ConfigJson, []byte("private-test-key")) || bytes.Contains(row.ConfigJson, []byte("test-certificate")) {
		t.Fatal("stored origin credentials")
	}
}

func TestImportListenerValidation(t *testing.T) {
	for _, l := range []edgeprotocol.ListenerConfig{
		{HTTPEnabled: true, HTTPPort: 443, HTTPSEnabled: true, HTTPSPort: 443},
		{TLSMinVersion: "TLS1_0"}, {HTTPPort: -1}, {HSTSPreload: true}, {HTTP3Enabled: true},
	} {
		bundle := validManagementBundle()
		bundle.Listener = l
		if _, err := createSiteBundle(t.Context(), nil, nil, "cluster", "owner", bundle); err == nil || !strings.Contains(err.Error(), "listener") {
			t.Fatalf("listener %+v: %v", l, err)
		}
	}
}
