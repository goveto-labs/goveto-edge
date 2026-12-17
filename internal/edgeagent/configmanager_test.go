package edgeagent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"goveto-edge/caddy/agentlog"
	"goveto-edge/internal/edgeprotocol"
	cachepolicy "goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

type nopLogSink struct{}

func (nopLogSink) WriteCaddyLog(string, uint64, time.Time, []byte) error { return nil }

func ensureAgentLogSink(t *testing.T) {
	t.Helper()
	agentlog.SetSink(nopLogSink{})
	t.Cleanup(func() { agentlog.SetSink(nil) })
}

func TestApplySitePersistenceFailureDoesNotAdvanceVersion(t *testing.T) {
	ensureAgentLogSink(t)
	parent := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(parent, []byte("file"), 0600); err != nil {
		t.Fatal(err)
	}
	agentPort := freePort(t)
	manager := NewConfigManager(filepath.Join(parent, "sites.json"), ":"+strconv.Itoa(agentPort))
	config := validHTTPConfig(t)
	first := manager.ApplySite(config)
	second := manager.ApplySite(config)
	if first == nil || second == nil {
		t.Fatal("expected persistence failures")
	}
	if !strings.Contains(first.Error(), "persist pending site config") {
		t.Fatalf("expected persist failure, got %v", first)
	}
	if strings.Contains(second.Error(), "version is not newer") {
		t.Fatalf("version was advanced after persistence failure: %v", second)
	}
	if manager.ConfigVersion() != 0 {
		t.Fatalf("config version advanced after failure: %d", manager.ConfigVersion())
	}
	_ = manager.Stop()
}

func TestApplySitePersistsAndRejectsStaleVersion(t *testing.T) {
	ensureAgentLogSink(t)
	path := filepath.Join(t.TempDir(), "sites.json")
	agentPort := freePort(t)
	manager := NewConfigManager(path, ":"+strconv.Itoa(agentPort))
	config := validHTTPConfig(t)
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply site: %v", err)
	}
	if manager.ConfigVersion() != 1 {
		t.Fatalf("config version: %d", manager.ConfigVersion())
	}
	if versions := manager.SiteVersions(); versions["site-1"] != 1 {
		t.Fatalf("site versions: %#v", versions)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]SiteConfig
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored["site-1"].Version != 1 {
		t.Fatalf("persisted version: %#v", stored)
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("replayed config: %v", err)
	}
	conflict := config
	conflict.Domains = []string{"conflict.example.com"}
	if err := manager.ApplySite(conflict); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("expected conflicting version error, got %v", err)
	}
	config.Version = 2
	config.Domains = []string{"updated.example.com"}
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply newer version: %v", err)
	}
	if manager.ConfigVersion() != 2 {
		t.Fatalf("config version after upgrade: %d", manager.ConfigVersion())
	}
	older := config
	older.Version = 1
	if err := manager.ApplySite(older); err == nil || !strings.Contains(err.Error(), "version is not newer") {
		t.Fatalf("expected stale version error, got %v", err)
	}
	if err := manager.Stop(); err != nil {
		t.Fatal(err)
	}
	restored := NewConfigManager(path, ":"+strconv.Itoa(freePort(t)))
	if err := restored.Restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored.ConfigVersion() != 2 {
		t.Fatalf("restored config version: %d", restored.ConfigVersion())
	}
	if err := restored.ApplySite(config); err != nil {
		t.Fatalf("replay after restart: %v", err)
	}
	_ = restored.Stop()
}

func TestApplySiteSameVersionMarshalFailureRejectsConservatively(t *testing.T) {
	ensureAgentLogSink(t)
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(freePort(t)))
	config := validHTTPConfig(t)
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply site: %v", err)
	}
	config.Cache = map[string]any{"unmarshalable": func() {}}
	err := manager.ApplySite(config)
	if err == nil || !strings.Contains(err.Error(), "marshal current") {
		t.Fatalf("expected marshal failure error, got %v", err)
	}
	if strings.Contains(err.Error(), "different content") {
		t.Fatalf("marshal failure reported as content conflict: %v", err)
	}
	if versions := manager.SiteVersions(); versions["site-1"] != 1 {
		t.Fatalf("site versions after rejection: %#v", versions)
	}
	_ = manager.Stop()
}

func TestSiteVersionsOmitsPersistedTombstones(t *testing.T) {
	ensureAgentLogSink(t)
	path := filepath.Join(t.TempDir(), "sites.json")
	manager := NewConfigManager(path, ":"+strconv.Itoa(freePort(t)))
	if err := manager.ApplySite(SiteConfig{SiteID: "deleted-site", Version: 9, Disabled: true}); err != nil {
		t.Fatalf("apply tombstone: %v", err)
	}
	if versions := manager.SiteVersions(); len(versions) != 0 {
		t.Fatalf("disabled site was reported as active: %#v", versions)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]SiteConfig
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if !stored["deleted-site"].Disabled || stored["deleted-site"].Version != 9 {
		t.Fatalf("tombstone was not persisted: %#v", stored)
	}
	_ = manager.Stop()
}

func TestApplyHTTPConfigProxiesMatchedHost(t *testing.T) {
	ensureAgentLogSink(t)
	var originVia string
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originVia = r.Header.Get("Via")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("proxied:" + r.URL.Path))
	}))
	defer origin.Close()

	originAddress := strings.TrimPrefix(origin.URL, "http://")
	port := freePort(t)
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(port))
	config := SiteConfig{
		SiteID:   "site-http",
		Version:  1,
		Domains:  []string{"site.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: originAddress}},
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply site: %v", err)
	}
	defer manager.Stop()

	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "site.example.test"
	response, err := edgeTestClient.Do(request)
	if err != nil {
		t.Fatalf("request site: %v", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "proxied:/hello" {
		t.Fatalf("unexpected proxy response: status=%d body=%q", response.StatusCode, body)
	}
	if got := response.Header.Get("Server"); got != "" {
		t.Fatalf("Server header should be stripped, got %q", got)
	}
	if got := response.Header.Get("Via"); got != "" {
		t.Fatalf("Via header should be stripped, got %q", got)
	}
	if originVia != "" {
		t.Fatalf("Via header should not be forwarded to origin, got %q", originVia)
	}

	unmatched, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	unmatched.Host = "unknown.example.test"
	unmatchedResponse, err := edgeTestClient.Do(unmatched)
	if err != nil {
		t.Fatalf("request unmatched host: %v", err)
	}
	defer unmatchedResponse.Body.Close()
	if unmatchedResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("unmatched host status=%d, want 404", unmatchedResponse.StatusCode)
	}
	if got := unmatchedResponse.Header.Get("Server"); got != "" {
		t.Fatalf("unmatched host Server header should be stripped, got %q", got)
	}
}

func TestRenderCaddyConfigIncludesACMEHTTPChallengeBeforeSiteRoutes(t *testing.T) {
	config := SiteConfig{
		SiteID: "site-acme", Version: 1, Domains: []string{"acme.example.com"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: 8080},
		Origins:  []OriginConfig{{Protocol: "http", Address: "origin:80"}},
	}
	config.ACMEChallenges = []ACMEChallengeConfig{{Domain: config.Domains[0], Token: "token-1", KeyAuth: "token-1.thumbprint"}}
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":8080", "")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	challengePath := "/.well-known/acme-challenge/token-1"
	if !strings.Contains(text, challengePath) || !strings.Contains(text, "token-1.thumbprint") {
		t.Fatalf("challenge route missing from %s", text)
	}
}

func TestRenderCaddyConfigAddsChallengeOnlyHTTPListenerForHTTPSOnlySite(t *testing.T) {
	ensureAgentLogSink(t)
	config := validHTTPSConfig(t)
	ca, caKey, _ := createTestCertificateAuthority(t)
	certificate, privateKeyPEM := createSignedCertificate(t, ca, caKey, config.Domains[0], true)
	config.Certificates = []CertificateConfig{{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]})),
		PrivateKeyPEM:  privateKeyPEM,
	}}
	config.Listener.HTTPEnabled = false
	config.Listener.RedirectHTTPToHTTPS = false
	config.ACMEChallenges = []ACMEChallengeConfig{{Domain: config.Domains[0], Token: "token", KeyAuth: "token.key"}}
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, "127.0.0.1:80", "")
	if err != nil {
		t.Fatal(err)
	}
	servers := parsedCaddyServers(t, encoded)
	challengeServer := requireCaddyServer(t, servers, listenerServerKey{port: 80})
	tlsServer := requireCaddyServer(t, servers, listenerServerKey{
		port: config.Listener.HTTPSPort, tls: true,
		h2: config.Listener.HTTP2Enabled, h3: config.Listener.HTTP3Enabled,
	})
	assertServerContainsRoute(t, challengeServer, "site_"+config.SiteID+"_acme_token", true)
	assertServerContainsSite(t, challengeServer, config, false)
	assertServerContainsRoute(t, tlsServer, "site_"+config.SiteID+"_acme_token", false)
	assertServerContainsSite(t, tlsServer, config, true)
	if got := asStringSlice(challengeServer["listen"]); len(got) != 1 || got[0] != "tcp/127.0.0.1:80" {
		t.Fatalf("challenge listener=%#v", got)
	}
	var caddyConfig *caddy.Config
	if err = json.Unmarshal(caddy.RemoveMetaFields(encoded), &caddyConfig); err != nil {
		t.Fatal(err)
	}
	if err = caddy.Validate(caddyConfig); err != nil {
		t.Fatalf("Caddy rejected HTTPS-only challenge config: %v", err)
	}
}

func TestRenderCaddyConfigAcceptsExpiredCertificateWithACMEChallenge(t *testing.T) {
	ensureAgentLogSink(t)
	config := validHTTPSConfig(t)
	ca, caKey, _ := createTestCertificateAuthority(t)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: config.Domains[0]},
		DNSNames:     []string{config.Domains[0]},
		NotBefore:    time.Now().UTC().Add(-48 * time.Hour),
		NotAfter:     time.Now().UTC().Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, publicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	config.Certificates = []CertificateConfig{{
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		PrivateKeyPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})),
	}}
	config.Listener.HTTPEnabled = true
	config.Listener.HTTPPort = 80
	config.Listener.RedirectHTTPToHTTPS = true
	config.ACMEChallenges = []ACMEChallengeConfig{{Domain: config.Domains[0], Token: "expired-tok", KeyAuth: "expired-tok.key"}}

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, "127.0.0.1:80", "")
	if err != nil {
		t.Fatal(err)
	}
	servers := parsedCaddyServers(t, encoded)
	httpServer := requireCaddyServer(t, servers, listenerServerKey{port: 80})
	assertServerContainsRoute(t, httpServer, "site_"+config.SiteID+"_acme_expired-tok", true)
	assertServerContainsRoute(t, httpServer, "site_"+config.SiteID+"_redirect", true)

	var caddyConfig *caddy.Config
	if err = json.Unmarshal(caddy.RemoveMetaFields(encoded), &caddyConfig); err != nil {
		t.Fatal(err)
	}
	if err = caddy.Validate(caddyConfig); err != nil {
		t.Fatalf("Caddy rejected ACME challenge config retaining expired certificate: %v", err)
	}
}

func TestManagedListenAddressPreservesNetworkAndHost(t *testing.T) {
	for _, test := range []struct {
		configured string
		want       string
	}{
		{configured: ":80", want: "tcp/:8443"},
		{configured: "127.0.0.1:80", want: "tcp/127.0.0.1:8443"},
		{configured: "tcp4/0.0.0.0:80", want: "tcp4/0.0.0.0:8443"},
		{configured: "tcp6/[::1]:80", want: "tcp6/[::1]:8443"},
	} {
		t.Run(test.configured, func(t *testing.T) {
			got, err := managedListenAddress(test.configured, 8443)
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("managedListenAddress()=%q want=%q", got, test.want)
			}
		})
	}
}

func TestRenderCaddyConfigBindsSiteMetadataToAccessLogger(t *testing.T) {
	config := validHTTPConfig(t)
	config.Version = 42
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"logger_names":{"` + config.Domains[0] + `":["site_` + config.SiteID + `"]}`,
		`"config_version":42`, `"site_id":"` + config.SiteID + `"`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("site access logger metadata %s missing from %s", expected, text)
		}
	}
}

func TestHTTPSOriginRendersTLSTransport(t *testing.T) {
	config := validHTTPConfig(t)
	config.Origins[0].Protocol = "https"
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"protocol":"goveto_http"`) || !strings.Contains(string(encoded), `"tls":{`) {
		t.Fatalf("HTTPS transport missing: %s", encoded)
	}
}

func TestRenderCaddyConfigHTTPSite(t *testing.T) {
	config := validHTTPConfig(t)
	config.Scheduler = "ip_hash"
	config.Origins[0].HostHeader = "origin.internal"
	config.Cache = enabledCachePolicy(t)
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "550e8400-e29b-41d4-a716-446655440000")
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		t.Fatal(err)
	}
	if admin, _ := parsed["admin"].(map[string]any); admin["disabled"] != true {
		t.Fatalf("admin should be disabled: %#v", parsed["admin"])
	}
	apps := parsed["apps"].(map[string]any)
	httpApp := apps["http"].(map[string]any)
	servers := httpApp["servers"].(map[string]any)
	edge := servers[listenerServerKey{port: config.Listener.HTTPPort}.name()].(map[string]any)
	if edge["idle_timeout"] != float64(30*time.Second) {
		t.Fatalf("unexpected server idle timeout: %#v", edge["idle_timeout"])
	}
	listen := asStringSlice(edge["listen"])
	if len(servers) != 1 || !contains(listen, "tcp/:"+strconv.Itoa(config.Listener.HTTPPort)) {
		t.Fatalf("unexpected listeners: %#v", listen)
	}
	if strings.Contains(string(encoded), `tcp/:80`) && config.Listener.HTTPPort != 80 {
		t.Fatalf("default :80 listener was added without a site declaration: %s", encoded)
	}
	routes := edge["routes"].([]any)
	if len(routes) < 1 {
		t.Fatalf("expected site routes, got %d", len(routes))
	}
	raw := string(encoded)
	for _, expected := range []string{`"format":"goveto_access"`, `"redacted_headers"`, `"authorization"`, `"x-forwarded-for"`} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("access log encoder is missing %s: %s", expected, raw)
		}
	}
	if strings.Contains(raw, "goveto_agent") {
		t.Fatalf("management API leaked onto the user traffic listener: %s", raw)
	}
	if !strings.Contains(raw, `"policy":"goveto_origin"`) || !strings.Contains(raw, `"scheduler":"ip_hash"`) {
		t.Fatalf("ip_hash was not mapped: %s", raw)
	}
	if !strings.Contains(raw, `"host_header":"origin.internal"`) || !strings.Contains(raw, `"Host":["{goveto.origin.host}"]`) {
		t.Fatalf("host header missing: %s", raw)
	}
	if !strings.Contains(raw, `"handler":"goveto_cache"`) {
		t.Fatalf("cache handler missing: %s", raw)
	}
	if !strings.Contains(raw, `"output":"goveto_buffer"`) {
		t.Fatalf("log buffer writer missing: %s", raw)
	}
	for _, expected := range []string{
		`"@id":"goveto_strip_identity_headers_edge_http_`,
		`"@id":"goveto_strip_identity_headers_errors_edge_http_`,
		`"delete":["Server","Via"]`,
		`"delete":["Via"]`,
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("caddy identity header stripping missing %s: %s", expected, raw)
		}
	}
}

func TestRenderCaddyConfigHTTPSSite(t *testing.T) {
	config := validHTTPSConfig(t)
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	httpsPort := ":" + strconv.Itoa(config.Listener.HTTPSPort)
	for _, want := range []string{
		`"status_code":301`,
		`"Strict-Transport-Security":["max-age=31536000; includeSubDomains; preload"]`,
		`"protocol_min":"tls1.3"`,
		`"certificate":"CERT"`,
		`"key":"KEY"`,
		`"h2"`,
		`"h3"`,
		httpsPort,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("missing %s in config: %s", want, raw)
		}
	}
}

func TestRenderCaddyConfigIsolatesListenerTLSAndProtocols(t *testing.T) {
	httpOnly := validHTTPConfig(t)
	httpOnly.SiteID = "http-only"
	httpOnly.Domains = []string{"plain.example.com"}
	httpsOnly := validHTTPSConfig(t)
	httpsOnly.SiteID = "https-only"
	httpsOnly.Domains = []string{"secure.example.com"}
	httpsOnly.Listener.HTTPEnabled = false
	httpsOnly.Listener.RedirectHTTPToHTTPS = false
	httpsOnly.Listener.HTTP3Enabled = false
	redirect := validHTTPSConfig(t)
	redirect.SiteID = "redirect"
	redirect.Domains = []string{"redirect.example.com"}
	redirect.Listener.HTTP2Enabled = false
	redirect.Listener.HTTP3Enabled = false

	encoded, err := renderCaddyConfig(map[string]SiteConfig{
		httpOnly.SiteID: httpOnly, httpsOnly.SiteID: httpsOnly, redirect.SiteID: redirect,
	}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	servers := parsedCaddyServers(t, encoded)
	if len(servers) != 4 {
		t.Fatalf("server count=%d want=4: %s", len(servers), encoded)
	}
	plain := requireCaddyServer(t, servers, listenerServerKey{port: httpOnly.Listener.HTTPPort})
	secure := requireCaddyServer(t, servers, listenerServerKey{port: httpsOnly.Listener.HTTPSPort, tls: true, h2: true})
	redirectHTTP := requireCaddyServer(t, servers, listenerServerKey{port: redirect.Listener.HTTPPort})
	redirectHTTPS := requireCaddyServer(t, servers, listenerServerKey{port: redirect.Listener.HTTPSPort, tls: true})
	assertServerContainsSite(t, plain, httpOnly, true)
	assertServerContainsSite(t, secure, httpsOnly, true)
	assertServerContainsSite(t, redirectHTTP, redirect, false)
	assertServerContainsSite(t, redirectHTTPS, redirect, true)
	assertServerContainsRoute(t, redirectHTTP, "site_"+redirect.SiteID+"_redirect", true)
	assertServerContainsRoute(t, redirectHTTPS, "site_"+redirect.SiteID+"_redirect", false)
	for _, test := range []struct {
		server map[string]any
		site   SiteConfig
	}{
		{plain, httpsOnly}, {plain, redirect}, {secure, httpOnly}, {secure, redirect},
		{redirectHTTP, httpOnly}, {redirectHTTP, httpsOnly}, {redirectHTTPS, httpOnly}, {redirectHTTPS, httpsOnly},
	} {
		assertServerContainsSite(t, test.server, test.site, false)
	}
	if _, ok := plain["tls_connection_policies"]; ok {
		t.Fatalf("plain HTTP server has TLS policies: %#v", plain)
	}
	if !contains(asStringSlice(secure["protocols"]), "h2") || contains(asStringSlice(secure["protocols"]), "h3") {
		t.Fatalf("HTTPS protocols leaked across listeners: %#v", secure["protocols"])
	}
	if got := asStringSlice(redirectHTTPS["protocols"]); len(got) != 1 || got[0] != "h1" {
		t.Fatalf("redirect HTTPS protocols=%#v want h1 only", got)
	}
	location := "https://{http.request.host}:" + strconv.Itoa(redirect.Listener.HTTPSPort) + "{http.request.uri}"
	if !strings.Contains(string(encoded), location) {
		t.Fatalf("custom-port redirect target %q missing: %s", location, encoded)
	}
}

func TestRenderCaddyConfigRejectsIncompatibleSharedPort(t *testing.T) {
	plain := validHTTPConfig(t)
	plain.SiteID = "plain"
	tlsSite := validHTTPSConfig(t)
	tlsSite.SiteID = "tls"
	tlsSite.Listener.HTTPEnabled = false
	tlsSite.Listener.RedirectHTTPToHTTPS = false
	tlsSite.Listener.HTTPSPort = plain.Listener.HTTPPort
	if _, err := renderCaddyConfig(map[string]SiteConfig{plain.SiteID: plain, tlsSite.SiteID: tlsSite}, ":80", ""); err == nil || !strings.Contains(err.Error(), "mix HTTP and HTTPS") {
		t.Fatalf("shared HTTP/TLS port error=%v", err)
	}

	first := validHTTPSConfig(t)
	first.SiteID = "first"
	first.Listener.HTTPEnabled = false
	first.Listener.RedirectHTTPToHTTPS = false
	first.Listener.HTTP3Enabled = false
	second := first
	second.SiteID = "second"
	second.Domains = []string{"second.example.com"}
	second.Listener.HTTP3Enabled = true
	if _, err := renderCaddyConfig(map[string]SiteConfig{first.SiteID: first, second.SiteID: second}, ":80", ""); err == nil || !strings.Contains(err.Error(), "HTTP/2 or HTTP/3") {
		t.Fatalf("shared protocol port error=%v", err)
	}
}

func TestListenerTLSIsolationOnRealSockets(t *testing.T) {
	ensureAgentLogSink(t)
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Host)
	}))
	defer origin.Close()
	originAddress := strings.TrimPrefix(origin.URL, "http://")

	httpPort, httpsPort := freePort(t), freePort(t)
	ca, caKey, _ := createTestCertificateAuthority(t)
	certificate, privateKeyPEM := createSignedCertificate(t, ca, caKey, "secure.example.test", true)
	certificatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}))
	httpSite := SiteConfig{
		SiteID: "plain", Version: 1, Domains: []string{"plain.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: httpPort},
		Origins:  []OriginConfig{{Protocol: "http", Address: originAddress}},
	}
	httpsSite := SiteConfig{
		SiteID: "secure", Version: 1, Domains: []string{"secure.example.test"},
		Listener:     ListenerConfig{HTTPSEnabled: true, HTTPSPort: httpsPort, HTTP2Enabled: true, TLSMinVersion: "TLS1_2"},
		Certificates: []CertificateConfig{{CertificatePEM: certificatePEM, PrivateKeyPEM: privateKeyPEM}},
		Origins:      []OriginConfig{{Protocol: "http", Address: originAddress}},
	}
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":80")
	if err := manager.ApplySite(httpSite); err != nil {
		t.Fatal(err)
	}
	if err := manager.ApplySite(httpsSite); err != nil {
		t.Fatal(err)
	}
	defer manager.Stop()

	plainClient := &http.Client{Timeout: 5 * time.Second}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/", nil)
	request.Host = httpsSite.Domains[0]
	response, err := plainClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("HTTPS-only host reached through HTTP listener: status=%d", response.StatusCode)
	}

	request, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/", nil)
	request.Host = httpSite.Domains[0]
	response, err = plainClient.Do(request)
	if err != nil {
		t.Fatalf("HTTP-only listener unexpectedly required TLS: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTP-only listener status=%d", response.StatusCode)
	}

	tlsClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS12, ServerName: httpsSite.Domains[0], InsecureSkipVerify: true,
	}}, Timeout: 5 * time.Second}
	request, _ = http.NewRequest(http.MethodGet, "https://127.0.0.1:"+strconv.Itoa(httpsPort)+"/", nil)
	request.Host = httpsSite.Domains[0]
	response, err = tlsClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS listener status=%d", response.StatusCode)
	}
}

func TestRedirectListenerIsolationOnRealSockets(t *testing.T) {
	ensureAgentLogSink(t)
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer origin.Close()
	httpPort, httpsPort := freePort(t), freePort(t)
	ca, caKey, _ := createTestCertificateAuthority(t)
	certificate, privateKeyPEM := createSignedCertificate(t, ca, caKey, "redirect.example.test", true)
	certificatePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}))
	site := SiteConfig{
		SiteID: "redirect", Version: 1, Domains: []string{"redirect.example.test"},
		Listener: ListenerConfig{
			HTTPEnabled: true, HTTPPort: httpPort, RedirectHTTPToHTTPS: true,
			HTTPSEnabled: true, HTTPSPort: httpsPort, HTTP2Enabled: true, TLSMinVersion: "TLS1_2",
		},
		Certificates: []CertificateConfig{{CertificatePEM: certificatePEM, PrivateKeyPEM: privateKeyPEM}},
		Origins:      []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
	}
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), "127.0.0.1:80")
	if err := manager.ApplySite(site); err != nil {
		t.Fatalf("apply dual-protocol redirect site: %v", err)
	}
	defer manager.Stop()

	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 5 * time.Second}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/path?q=1", nil)
	request.Host = site.Domains[0] + ":" + strconv.Itoa(httpPort)
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	wantLocation := "https://" + site.Domains[0] + ":" + strconv.Itoa(httpsPort) + "/path?q=1"
	if response.StatusCode != http.StatusMovedPermanently || response.Header.Get("Location") != wantLocation {
		t.Fatalf("redirect status=%d location=%q want=%q", response.StatusCode, response.Header.Get("Location"), wantLocation)
	}
}

func TestRenderCaddyConfigMultipleSitesSorted(t *testing.T) {
	a := validHTTPConfig(t)
	a.SiteID = "site-b"
	a.Domains = []string{"b.example.com"}
	b := validHTTPConfig(t)
	b.SiteID = "site-a"
	b.Domains = []string{"a.example.com"}
	b.Listener.HTTPPort = a.Listener.HTTPPort
	encoded, err := renderCaddyConfig(map[string]SiteConfig{
		a.SiteID: a,
		b.SiteID: b,
	}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	suffix := "_edge_http_" + strconv.Itoa(a.Listener.HTTPPort)
	idxA := strings.Index(raw, `"@id":"site_site-a`+suffix+`"`)
	idxB := strings.Index(raw, `"@id":"site_site-b`+suffix+`"`)
	if idxA < 0 || idxB < 0 || idxA > idxB {
		t.Fatalf("sites not sorted by id: a=%d b=%d raw=%s", idxA, idxB, raw)
	}
}

func TestRenderCaddyConfigRejectsUnknownScheduler(t *testing.T) {
	config := validHTTPConfig(t)
	config.Scheduler = "not_a_real_policy"
	_, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err == nil {
		t.Fatal("expected unknown scheduler to fail")
	}
}

func TestMixedOriginProtocolsRejected(t *testing.T) {
	config := validHTTPConfig(t)
	config.Origins = append(config.Origins, OriginConfig{Protocol: "https", Address: "origin-2:443"})
	if err := config.Validate(); err == nil {
		t.Fatal("expected mixed protocols to be rejected")
	}
}

func TestRenderCaddyConfigDefaultsIdleLimitToConnectionCap(t *testing.T) {
	config := validHTTPConfig(t)
	config.OriginPolicy.Transport.MaxConnsPerHost = 64
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"max_conns_per_host":64`, `"max_idle_conns_per_host":64`} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("missing origin transport setting %s", want)
		}
	}
}

func TestRenderCaddyConfigMapsOriginGovernance(t *testing.T) {
	config := validHTTPConfig(t)
	config.Origins = []OriginConfig{
		{Protocol: "https", Address: "[2001:db8::1]:443", HostHeader: "primary.internal", Weight: 7},
		{Protocol: "https", Address: "[2001:db8::2]:443", HostHeader: "backup.internal", Weight: 2, Priority: 10},
	}
	config.OriginPolicy = edgeprotocol.OriginPolicyConfig{
		TimeoutMS: 17000,
		Headers:   map[string][]string{"X-Origin-Token": {"secret"}},
		PassiveHealth: edgeprotocol.OriginPassiveHealthConfig{
			Enabled: true, FailDurationMS: 45000, MaxFails: 5,
			UnhealthyStatus: []int{500, 503}, UnhealthyLatencyMS: 2500, UnhealthyRequestCount: 64,
		},
		Transport: edgeprotocol.OriginTransportConfig{
			DialTimeoutMS: 1100, TLSHandshakeTimeoutMS: 2200, ResponseHeaderTimeoutMS: 3300,
			ReadTimeoutMS: 4400, WriteTimeoutMS: 5500, IPVersion: "ipv6",
			MaxConnsPerHost: 333, KeepAliveMaxIdleConnsPerHost: 111, KeepAliveIdleTimeoutMS: 77000,
			TLSServerName: "tls.internal", TLSInsecureSkipVerify: true,
			TLSClientCertificatePEM: "CLIENT CERT", TLSClientPrivateKeyPEM: "CLIENT KEY",
		},
		Retry: edgeprotocol.OriginRetryConfig{Retries: 4, TryDurationMS: 6000, TryIntervalMS: 300},
	}
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	for _, expected := range []string{
		`"dial":"tcp6/[2001:db8::1]:443"`, `"weight":7`, `"priority":10`,
		`"max_fails":5`,
		`"dial_timeout":1100000000`, `"handshake_timeout":2200000000`,
		`"response_header_timeout":3300000000`, `"read_timeout":4400000000`, `"write_timeout":5500000000`,
		`"max_conns_per_host":333`, `"max_idle_conns_per_host":111`, `"idle_timeout":77000000000`,
		`"server_name":"tls.internal"`, `"insecure_skip_verify":true`,
		`"client_certificate_pem":"CLIENT CERT"`, `"client_private_key_pem":"CLIENT KEY"`,
		`"X-Origin-Token":["secret"]`, `"handler":"goveto_origin_metrics"`, `"timeout":17000000000`,
		`"retries":4`, `"try_duration":6000000000`, `"try_interval":300000000`,
		`"unhealthy_status":[500,503]`, `"unhealthy_latency":2500000000`, `"max_requests":64`,
		`{http.reverse_proxy.status_code} in [500,503]`,
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("missing origin governance setting %s in %s", expected, raw)
		}
	}
	for _, forbidden := range []string{`"active":`, `"unhealthy_request_count":`} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("probe-based health setting %s must not be rendered in %s", forbidden, raw)
		}
	}
	if !strings.Contains(raw, `"method":["GET","HEAD","PUT","DELETE","OPTIONS","TRACE"]`) || strings.Contains(raw, `"method":["GET","HEAD","POST"`) {
		t.Fatalf("retry matcher is not restricted to idempotent methods: %s", raw)
	}
}

func TestRenderDefaultOriginPoolLeavesActiveConnectionsUnlimited(t *testing.T) {
	config := validHTTPConfig(t)
	config.Origins = append(config.Origins, OriginConfig{Protocol: "http", Address: "backup:80", Priority: 10})
	config.OriginPolicy = edgeprotocol.DefaultOriginPolicy()
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	if strings.Contains(raw, `"max_conns_per_host"`) {
		t.Fatalf("default origin transport unexpectedly capped active connections: %s", raw)
	}
	if !strings.Contains(raw, `"max_idle_conns_per_host":128`) || !strings.Contains(raw, `"idle_timeout":120000000000`) {
		t.Fatalf("default origin keep-alive pool was not rendered: %s", raw)
	}
	if !strings.Contains(raw, `"unhealthy_status":[502,503,504]`) || !strings.Contains(raw, `status_code} in [502,503,504]`) {
		t.Fatalf("default response status failover was not rendered: %s", raw)
	}
}

func TestRenderSingleOriginDisablesPassiveEjection(t *testing.T) {
	config := validHTTPConfig(t)
	config.OriginPolicy = edgeprotocol.DefaultOriginPolicy()
	config.OriginPolicy.PassiveHealth.UnhealthyRequestCount = 5
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	for _, forbidden := range []string{`"health_checks"`, `"unhealthy_status"`, `"max_requests"`, `status_code} in`} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("single-origin config rendered passive ejection setting %s: %s", forbidden, raw)
		}
	}
	if !strings.Contains(raw, `{http.reverse_proxy.is_transport_error} == true`) {
		t.Fatalf("single-origin transport retry matcher missing: %s", raw)
	}
}

func TestRenderDisabledPassiveHealthOmitsStatusFailover(t *testing.T) {
	config := validHTTPConfig(t)
	config.OriginPolicy = edgeprotocol.DefaultOriginPolicy()
	config.OriginPolicy.PassiveHealth.Enabled = false
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	if strings.Contains(raw, `"health_checks"`) || strings.Contains(raw, `"unhealthy_status"`) || strings.Contains(raw, `status_code} in`) {
		t.Fatalf("disabled passive health rendered status failover: %s", raw)
	}
	if !strings.Contains(raw, `{http.reverse_proxy.is_transport_error} == true`) {
		t.Fatalf("transport retry matcher missing: %s", raw)
	}
}

func TestApplySiteUsesPerOriginHostHeaders(t *testing.T) {
	ensureAgentLogSink(t)
	origins := make([]*httptest.Server, 0, 2)
	addresses := make([]string, 0, 2)
	for index := range 2 {
		name := "origin-" + strconv.Itoa(index+1)
		server := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
			_, _ = w.Write([]byte(name + ":" + request.Host))
		}))
		origins = append(origins, server)
		addresses = append(addresses, strings.TrimPrefix(server.URL, "http://"))
	}
	defer func() {
		for _, server := range origins {
			server.Close()
		}
	}()

	port := freePort(t)
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(port))
	config := SiteConfig{
		SiteID: "host-isolation", Version: 1, Domains: []string{"hosts.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins: []OriginConfig{
			{Protocol: "http", Address: addresses[0], HostHeader: "one.internal", Weight: 1},
			{Protocol: "http", Address: addresses[1], HostHeader: "two.internal", Weight: 1},
		},
		OriginPolicy: edgeprotocol.OriginPolicyConfig{
			TimeoutMS:     2000,
			PassiveHealth: edgeprotocol.OriginPassiveHealthConfig{Enabled: false},
		},
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply site: %v", err)
	}
	defer manager.Stop()

	bodies := map[string]bool{}
	for range 4 {
		request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/", nil)
		request.Host = "hosts.example.test"
		response, err := edgeTestClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		bodies[string(body)] = true
	}
	if !bodies["origin-1:one.internal"] || !bodies["origin-2:two.internal"] {
		t.Fatalf("per-origin Host headers were not preserved: %#v", bodies)
	}
}

func TestCacheConfigUsesNativeHandlerWithoutInternalAPI(t *testing.T) {
	config := validHTTPConfig(t)
	config.Cache = enabledCachePolicy(t)
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if !strings.Contains(text, `"handler":"goveto_cache"`) {
		t.Fatalf("native cache handler config is invalid: %s", text)
	}
}

func TestCacheConfigSkipsCacheRoutesWhenRulesAreEmpty(t *testing.T) {
	config := validHTTPConfig(t)
	config.Cache = toMap(t, cachepolicy.DefaultCachePolicy())

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if strings.Contains(text, `"handler":"goveto_cache"`) || strings.Contains(text, `"@id":"site_site-1_cache_`) {
		t.Fatalf("empty cache rules generated cache routes: %s", text)
	}
}

func TestCacheConfigSkipsCacheRoutesInDevMode(t *testing.T) {
	config := validHTTPConfig(t)
	policy := cachePolicyWithCatchAllRule()
	policy.DevMode = true
	config.Cache = toMap(t, policy)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	if strings.Contains(text, `"handler":"goveto_cache"`) || strings.Contains(text, `"@id":"site_site-1_cache_`) {
		t.Fatalf("dev mode generated cache routes: %s", text)
	}
	if !strings.Contains(text, `"@id":"site_site-1_edge_http_`) {
		t.Fatalf("dev mode removed the plain proxy route: %s", text)
	}
}

func TestCacheConfigPassesPrivateDynamicLimitToSimpleFS(t *testing.T) {
	config := validHTTPConfig(t)
	config.Cache = enabledCachePolicy(t)
	encoded, err := renderCaddyConfig(
		map[string]SiteConfig{config.SiteID: config},
		":80",
		"node-host",
		NodeConfig{
			CacheDirectory:      "/var/cache/goveto",
			AutoMaxSize:         true,
			MaxDiskUsagePercent: 77,
			DebugMode:           true,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"handler":"goveto_cache"`,
		`"path":"/var/cache/goveto/site-1"`,
		`"auto_max_size":true`,
		`"max_disk_usage_percent":77`,
		`"debug":true`,
		`"coalesce":true`,
		`"key_parts":["METHOD","HOST","PATH","QUERY"]`,
		`"cache_range_requests":true`,
		`"max_body_bytes":67108864`,
		`"stale_while_revalidate_ttl":30`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing SimpleFS cache policy %s: %s", expected, text)
		}
	}
}

func TestCacheConfigRendersAdvancedPolicy(t *testing.T) {
	config := validHTTPConfig(t)
	policy := cachePolicyWithCatchAllRule()
	policy.Methods = []string{http.MethodGet, http.MethodPost}
	policy.CacheKey.Parts = []string{
		cachepolicy.CacheKeyPartMethod,
		cachepolicy.CacheKeyPartHost,
		cachepolicy.CacheKeyPartPath,
	}
	policy.CacheKey.Headers = []string{"Accept-Language"}
	normalizeQuery := true
	policy.CacheKey.Query.Normalize = &normalizeQuery
	policy.CacheKey.Query.Exclude = []string{"utm_source"}
	policy.CacheKey.Cookies = []string{"session", "ab_test"}
	policy.Rules[0].TTL.OverrideClientTTL = true
	policy.Rules[0].TTL.ClientSeconds = 60
	policy.BypassCacheControl = []string{"max-age=0", "no-store"}
	config.Cache = toMap(t, policy)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"method":["GET","POST"]`,
		`"key_parts":["METHOD","HOST","PATH"]`,
		`"key_headers":["Accept-Language"]`,
		`"hash_key":false`,
		`"hide_key":false`,
		`"key_query_normalize":true`,
		`"key_query_exclude":["utm_source"]`,
		`"key_cookies":["ab_test","session"]`,
		`"override_client_ttl":true`,
		`"client_ttl":60`,
		`"bypass_cache_control":["max-age=0","no-store"]`,
		`"coalesce":false`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing advanced cache policy %s: %s", expected, text)
		}
	}
}

func TestCacheConfigRendersPerRuleKeyAndBehaviorOverrides(t *testing.T) {
	config := validHTTPConfig(t)
	policy := cachepolicy.DefaultCachePolicy()
	disable := false
	normalizeFalse := false
	customBypass := []string{"s-maxage=0"}
	policy.Rules = []cachepolicy.CacheRule{{
		Name: "API Override",
		TTL:  cachepolicy.CacheTTL{DefaultSeconds: 120},
		Conditions: cachepolicy.CacheConditions{GroupOperator: "OR", Groups: []cachepolicy.CacheConditionGroup{{
			Operator: "OR", Rules: []cachepolicy.CacheConditionRule{{Type: "PATH_PREFIX", Values: []string{"/api/"}}},
		}}},
		CacheKey: &cachepolicy.CacheKey{
			Parts:   []string{cachepolicy.CacheKeyPartPath, cachepolicy.CacheKeyPartQuery},
			Headers: []string{"X-Locale"},
			Cookies: []string{"region"},
			Query:   cachepolicy.QueryKey{Normalize: &normalizeFalse, Include: []string{"page"}},
		},
		Methods:            []string{http.MethodGet, http.MethodPost},
		BypassCacheControl: &customBypass,
		RequestCoalescing:  &disable,
		CacheRangeRequests: &disable,
		Stale:              &cachepolicy.CacheStale{Enabled: true, IfErrorSeconds: 60, WhileRevalidateSeconds: 15},
	}}
	config.Cache = toMap(t, policy)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"method":["GET","POST"]`,
		`"key_parts":["PATH","QUERY"]`,
		`"key_headers":["X-Locale"]`,
		`"key_cookies":["region"]`,
		`"key_query_normalize":false`,
		`"key_query_include":["page"]`,
		`"bypass_cache_control":["s-maxage=0"]`,
		`"cache_range_requests":false`,
		`"coalesce":false`,
		`"stale_if_error_ttl":60`,
		`"stale_while_revalidate_ttl":15`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing per-rule override %s: %s", expected, text)
		}
	}
}

func TestCacheConfigRendersPerRuleTTLInOrder(t *testing.T) {
	config := validHTTPConfig(t)
	policy := cachePolicyWithCatchAllRule()
	fallback := policy.Rules[0]
	policy.Rules = []cachepolicy.CacheRule{
		{
			Name: "Assets",
			TTL:  cachepolicy.CacheTTL{DefaultSeconds: 3600, Status: map[string]int{"404": 30}},
			Conditions: cachepolicy.CacheConditions{GroupOperator: "OR", Groups: []cachepolicy.CacheConditionGroup{{
				Operator: "OR", Rules: []cachepolicy.CacheConditionRule{{Type: "PATH_PREFIX", Values: []string{"/assets/"}}},
			}}},
		},
		fallback,
	}
	config.Cache = toMap(t, policy)
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"@id":"site_site-1_cache_0_edge_http_`, `"@id":"site_site-1_cache_1_edge_http_`,
		`"default_ttl":3600`, `"404":30`, `"default_ttl":300`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing per-rule cache config %s: %s", expected, text)
		}
	}
	if strings.Index(text, `"@id":"site_site-1_cache_0_edge_http_`) > strings.Index(text, `"@id":"site_site-1_cache_1_edge_http_`) {
		t.Fatal("cache rule route order changed")
	}
}

func TestCacheConfigRejectsLegacyPublicPurgeMethod(t *testing.T) {
	config := validHTTPConfig(t)
	config.Cache = enabledCachePolicy(t)
	config.Cache["allow_purge_method"] = true

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	if strings.Contains(raw, "goveto_cache_purge") {
		t.Fatalf("legacy policy enabled the public purge handler: %s", raw)
	}
	rejectIndex := strings.Index(raw, `"@id":"site_site-1_reject_purge_edge_http_`)
	proxyIndex := strings.Index(raw, `"@id":"site_site-1_edge_http_`)
	if rejectIndex < 0 || proxyIndex < 0 || rejectIndex > proxyIndex {
		t.Fatalf("PURGE rejection is missing or follows the proxy route: %s", raw)
	}
}

func TestDecodeCachePolicyDoesNotMergeDefaultRuleTTL(t *testing.T) {
	policy := cachePolicyWithCatchAllRule()
	policy.Rules[0].TTL.Status = map[string]int{}
	decoded, configured, err := decodeCachePolicy(toMap(t, policy))
	if err != nil {
		t.Fatal(err)
	}
	if !configured || len(decoded.Rules) != 1 || len(decoded.Rules[0].TTL.Status) != 0 {
		t.Fatalf("cache policy inherited default rule TTLs: %#v", decoded.Rules)
	}
}

func TestDecodeCachePolicyKeepsEmptyRules(t *testing.T) {
	policy := cachepolicy.DefaultCachePolicy()
	decoded, configured, err := decodeCachePolicy(toMap(t, policy))
	if err != nil {
		t.Fatal(err)
	}
	if !configured || len(decoded.Rules) != 0 {
		t.Fatalf("empty cache rules changed during decode: %#v", decoded.Rules)
	}
}

func TestDeliveryCORSRoutesRequireCrossOriginHeaders(t *testing.T) {
	site := SiteConfig{SiteID: "cors-site", Domains: []string{"cors.example.test"}}
	policy := cachepolicy.DefaultDeliveryPolicy()
	policy.CORS = cachepolicy.CORSConfig{Enabled: true, AllowOrigins: []string{"*"}, AllowMethods: []string{"GET", "OPTIONS"}}
	if err := policy.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}

	preflight := routeByID(t, deliveryPreludeRoutes(site, policy), "site_cors-site_cors_preflight")
	preflightMatch := preflight["match"].([]any)[0].(map[string]any)
	preflightHeaders := preflightMatch["header"].(map[string][]string)
	if len(preflightHeaders["Origin"]) == 0 || len(preflightHeaders["Access-Control-Request-Method"]) == 0 {
		t.Fatalf("preflight route does not require CORS headers: %#v", preflightMatch)
	}

	actual := deliveryCORSRoute(site, policy)
	actualMatch := actual["match"].([]any)[0].(map[string]any)
	actualHeaders := actualMatch["header"].(map[string][]string)
	if values := actualHeaders["Origin"]; len(values) != 1 || values[0] != "*" {
		t.Fatalf("actual CORS route matches requests without Origin: %#v", actualMatch)
	}
}

func TestDeliveryProtocolFlagsRejectOtherUpgradesIndependently(t *testing.T) {
	ensureAgentLogSink(t)
	config := SiteConfig{
		SiteID: "site-1", Version: 1, Domains: []string{"example.com"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: 18080},
		Origins:  []OriginConfig{{Protocol: "http", Address: "origin:80"}},
	}
	policy := cachepolicy.DefaultDeliveryPolicy()
	config.Delivery = toMap(t, policy)

	routes := deliveryPreludeRoutes(config, policy)
	rejection := routeByID(t, routes, "site_site-1_reject_upgrade")
	match := rejection["match"].([]any)[0].(map[string]any)
	if _, ok := match["not"]; !ok {
		t.Fatalf("WebSocket-only policy did not reject non-WebSocket upgrades: %#v", match)
	}

	policy.Protocols = cachepolicy.ProtocolConfig{HTTPUpgrade: true}
	routes = deliveryPreludeRoutes(config, policy)
	rejection = routeByID(t, routes, "site_site-1_reject_upgrade")
	match = rejection["match"].([]any)[0].(map[string]any)
	if _, ok := match["header_regexp"]; !ok {
		t.Fatalf("generic Upgrade policy did not reject WebSocket: %#v", match)
	}

	policy = cachepolicy.DefaultDeliveryPolicy()
	config.Delivery = toMap(t, policy)
	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	var caddyConfig caddy.Config
	if err = json.Unmarshal(caddy.RemoveMetaFields(encoded), &caddyConfig); err != nil {
		t.Fatal(err)
	}
	if err = caddy.Validate(&caddyConfig); err != nil {
		t.Fatalf("Caddy rejected independent Upgrade matchers: %v", err)
	}
}

func TestDeliverySplitRouteKeepsPoolPathConstraint(t *testing.T) {
	site := SiteConfig{SiteID: "split-site", Domains: []string{"split.example.test"}}
	policy := cachepolicy.DefaultDeliveryPolicy()
	policy.OriginPools = []cachepolicy.PathOriginPool{{
		Name: "api", Paths: []string{"/api/*"}, Origins: []cachepolicy.DeliveryOrigin{{Protocol: "http", Address: "api.internal:80"}},
	}}
	policy.Splits = []cachepolicy.TrafficSplitRule{{Name: "canary", Pool: "api", Percentage: 10}}
	if err := policy.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	baseProxy := map[string]any{
		"load_balancing": map[string]any{},
		"transport":      map[string]any{"protocol": "goveto_http"},
	}
	routes, err := deliveryPoolRoutes(site, policy, nil, baseProxy, edgeprotocol.DefaultOriginPolicy(), map[string]any{"handler": "goveto_origin_metrics", "site_id": site.SiteID}, defaultNodeConfig())
	if err != nil {
		t.Fatal(err)
	}
	split := routeByID(t, routes, "site_split-site_split_0")
	match := split["match"].([]any)[0].(map[string]any)
	paths, ok := match["path"].([]string)
	if !ok || len(paths) != 1 || paths[0] != "/api/*" {
		t.Fatalf("split route lost pool path constraint: %#v", match)
	}
}

func TestDeliveryHTTPSPoolPreservesPrivateCAAndMTLS(t *testing.T) {
	_, _, caPEM := createTestCertificateAuthority(t)
	originPolicy := edgeprotocol.DefaultOriginPolicy()
	originPolicy.Transport.TLSRootCAPEM = []string{caPEM}
	originPolicy.Transport.TLSClientCertificatePEM = "client certificate"
	originPolicy.Transport.TLSClientPrivateKeyPEM = "client private key"
	baseProxy := map[string]any{
		"load_balancing": map[string]any{},
		"transport": map[string]any{
			"protocol": "goveto_http", "max_conns_per_host": 512,
			"keep_alive": map[string]any{"max_idle_conns_per_host": 128, "idle_timeout": int64(120 * time.Second)},
		},
	}
	pool := cachepolicy.PathOriginPool{
		Name: "secure", Paths: []string{"/*"},
		Origins: []cachepolicy.DeliveryOrigin{{Protocol: "https", Address: "secure.internal:443", Weight: 1}},
	}
	proxy, err := deliveryProxy(baseProxy, pool, "site", originPolicy)
	if err != nil {
		t.Fatal(err)
	}
	transport := proxy["transport"].(map[string]any)
	tlsConfig := transport["tls"].(map[string]any)
	if _, ok := tlsConfig["ca"]; !ok {
		t.Fatalf("private CA was dropped from HTTPS pool transport: %#v", transport)
	}
	if transport["client_certificate_pem"] != "client certificate" || transport["client_private_key_pem"] != "client private key" {
		t.Fatalf("mTLS credentials were dropped from HTTPS pool transport: %#v", transport)
	}
	keepAlive := transport["keep_alive"].(map[string]any)
	if transport["max_conns_per_host"] != float64(512) || keepAlive["max_idle_conns_per_host"] != float64(128) {
		t.Fatalf("connection pool settings were dropped from delivery transport: %#v", transport)
	}
}

func routeByID(t *testing.T, routes []any, id string) map[string]any {
	t.Helper()
	for _, raw := range routes {
		route, ok := raw.(map[string]any)
		if ok && route["@id"] == id {
			return route
		}
	}
	t.Fatalf("route %q not found in %#v", id, routes)
	return nil
}

func TestCompressionConfigRendersAllSettings(t *testing.T) {
	config := validHTTPConfig(t)
	policy := cachepolicy.DefaultCompressionPolicy()
	policy.Enabled = true
	policy.Recompress = true
	policy.MinimumLength = 2048
	policy.MaximumLength = 4 << 20
	policy.ExcludedPaths = []string{"/downloads", "/api/export"}
	config.Compression = toMap(t, policy)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{
		`"handler":"goveto_compression"`,
		`"recompress":true`,
		`"minimum_length":2048`,
		`"maximum_length":4194304`,
		`"excluded_paths":["/api/export","/downloads"]`,
		`"mime_types"`,
		`"excluded_extensions"`,
	} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing compression setting %s: %s", expected, text)
		}
	}
}

func TestCompressionConfigRejectsInvalidPolicy(t *testing.T) {
	config := validHTTPConfig(t)
	config.Compression = map[string]any{
		"enabled":        true,
		"extensions":     []string{"html"},
		"minimum_length": 1000,
		"maximum_length": 100,
	}
	if _, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host"); err == nil {
		t.Fatal("expected invalid compression policy to fail")
	}
}

func TestSecurityConfigRendersWAF(t *testing.T) {
	config := validHTTPConfig(t)
	waf := cachepolicy.DefaultWAFPolicy()
	waf.Enabled = true
	waf.TrustedProxyChain = true
	waf.TrustedProxies = []string{"203.0.113.0/24"}
	waf.RuleSets = []cachepolicy.WAFRuleSet{{
		ID: "custom", Name: "Custom", Enabled: true,
		Rules: []cachepolicy.WAFRule{{
			ID: "admin", Name: "Admin", Enabled: true, Type: cachepolicy.WAFRuleTypeMatch,
			Conditions: cachepolicy.WAFConditions{Operator: "AND", Groups: []cachepolicy.WAFConditionGroup{{Operator: "AND", Conditions: []cachepolicy.WAFCondition{{Field: "PATH", Operator: "PREFIX", Value: "/admin"}}}}},
			Action:     cachepolicy.WAFAction{Type: cachepolicy.WAFActionBlock, StatusCode: http.StatusForbidden},
		}, {
			ID: "cc", Name: "CC", Enabled: true, Type: cachepolicy.WAFRuleTypeRateLimit,
			Key: "CLIENT_IP", Requests: 20, WindowSeconds: 10,
			Action: cachepolicy.WAFAction{Type: cachepolicy.WAFActionShowPage, StatusCode: http.StatusTooManyRequests, Response: cachepolicy.WAFResponse{Type: cachepolicy.WAFResponseDefault}},
		}},
	}}
	config.WAF = toMap(t, waf)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, expected := range []string{`"handler":"goveto_waf"`, `"site_id":"site-1"`, `"trusted_proxy_chain":true`, `"trusted_proxies":["203.0.113.0/24"]`, `"rule_sets"`, `"window_seconds":10`} {
		if !strings.Contains(text, expected) {
			t.Fatalf("missing security policy %s: %s", expected, text)
		}
	}
}

func TestManagedGeoIPPathIsRequiredAndInjected(t *testing.T) {
	config := validHTTPConfig(t)
	waf := cachepolicy.WAFPolicy{Enabled: true, GeoIPDatabase: "/client/controlled.mmdb", RuleSets: []cachepolicy.WAFRuleSet{{
		ID: "geo", Name: "Geo", Enabled: true, Rules: []cachepolicy.WAFRule{{
			ID: "country", Name: "Country", Enabled: true, Type: cachepolicy.WAFRuleTypeMatch,
			Conditions: cachepolicy.WAFConditions{Operator: "AND", Groups: []cachepolicy.WAFConditionGroup{{Operator: "AND", Conditions: []cachepolicy.WAFCondition{{Field: "COUNTRY", Operator: "EQUALS", Value: "US"}}}}},
			Action:     cachepolicy.WAFAction{Type: cachepolicy.WAFActionBlock, StatusCode: http.StatusForbidden},
		}},
	}}}
	config.WAF = toMap(t, waf)
	if _, err := renderManagedCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", ""); !errors.Is(err, ErrGeoIPUnavailable) {
		t.Fatalf("expected missing managed database error, got %v", err)
	}
	path := filepath.Join(t.TempDir(), "GeoLite2-City.mmdb")
	fixture, err := os.ReadFile(filepath.Join("..", "testdata", "GeoIP2-City-Test.mmdb"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, err := renderManagedCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"geoip_database":"`+path+`"`) || strings.Contains(string(encoded), "/client/controlled.mmdb") {
		t.Fatalf("managed GeoIP path was not injected: %s", encoded)
	}
	if err := os.WriteFile(path, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = renderManagedCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", path); !errors.Is(err, ErrGeoIPUnavailable) {
		t.Fatalf("expected corrupt managed database to enter recovery mode, got %v", err)
	}
}

func TestCaptchaConfigPassesPublishedChallengeSecret(t *testing.T) {
	config := validHTTPConfig(t)
	waf := cachepolicy.DefaultWAFPolicy()
	waf.Enabled = true
	waf.RuleSets = []cachepolicy.WAFRuleSet{{
		ID: "shield", Name: "Shield", Enabled: true,
		Rules: []cachepolicy.WAFRule{{
			ID: "captcha", Name: "Captcha", Enabled: true, Type: cachepolicy.WAFRuleTypeMatch,
			Conditions: cachepolicy.WAFConditions{Operator: "AND", Groups: []cachepolicy.WAFConditionGroup{{Operator: "AND", Conditions: []cachepolicy.WAFCondition{{Field: "PATH", Operator: "PREFIX", Value: "/"}}}}},
			Action:     cachepolicy.WAFAction{Type: cachepolicy.WAFActionCaptcha},
		}},
	}}
	config.WAF = toMap(t, waf)
	config.WAF["challenge_secret"] = "published-secret"

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":80", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"challenge_secret":"published-secret"`) {
		t.Fatalf("rendered config omitted CAPTCHA challenge secret: %s", encoded)
	}
}

func TestDeliveryConfigRendersHeadersRoutesPoolsAndSplits(t *testing.T) {
	ensureAgentLogSink(t)
	config := SiteConfig{
		SiteID: "delivery-site", Version: 1, Domains: []string{"delivery.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: 8080},
		Origins:  []OriginConfig{{Protocol: "http", Address: "default-origin:80", Weight: 1}},
	}
	delivery := cachepolicy.DefaultDeliveryPolicy()
	delivery.RequestHeaders = []cachepolicy.HeaderRule{{Operation: "SET", Name: "X-Origin-Env", Value: "production"}}
	delivery.ResponseHeaders = []cachepolicy.HeaderRule{{Operation: "SET", Name: "X-Edge", Value: "goveto"}}
	delivery.Rewrites = []cachepolicy.RewriteRule{{Path: "/legacy/*", Replacement: "/current{http.request.uri.path}"}}
	delivery.Redirects = []cachepolicy.RedirectRule{{Path: "/moved", Location: "/new", Status: 308}}
	delivery.CORS = cachepolicy.CORSConfig{Enabled: true, AllowOrigins: []string{"https://app.example.test"}, AllowMethods: []string{"GET", "OPTIONS"}}
	delivery.Protocols = cachepolicy.ProtocolConfig{WebSocket: true, GRPC: true, HTTPUpgrade: true}
	delivery.ErrorPages = []cachepolicy.ErrorPage{{Statuses: []int{404, 502}, ContentType: "text/html", Body: "custom error"}}
	delivery.OriginPrefix = "/production"
	delivery.OriginPools = []cachepolicy.PathOriginPool{{
		Name: "api", Paths: []string{"/api/*"}, Scheduler: "weighted_round_robin",
		Origins: []cachepolicy.DeliveryOrigin{{Protocol: "https", Address: "api-origin:443", HostHeader: "api.internal", Weight: 3}},
	}}
	delivery.Splits = []cachepolicy.TrafficSplitRule{{Name: "canary", Pool: "api", CookieName: "cohort", Value: "canary", Percentage: 25}}
	if err := delivery.NormalizeAndValidate(); err != nil {
		t.Fatal(err)
	}
	config.Delivery = toMap(t, delivery)

	encoded, err := renderCaddyConfig(map[string]SiteConfig{config.SiteID: config}, ":8080", "node-host")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(encoded)
	for _, expected := range []string{
		`"X-Origin-Env":["production"]`, `"X-Edge":["goveto"]`, `"handler":"rewrite"`,
		`"status_code":308`, `"Access-Control-Allow-Origin"`, `"versions":["1.1","2","h2c"]`,
		`"handle_response"`, `"uri":"/production{http.request.uri.path}?{http.request.uri.query}"`,
		`"path":["/api/*"]`, `"policy":"goveto_origin"`, `"goveto_split"`, `"cookie_name":"cohort"`,
	} {
		if !strings.Contains(raw, expected) {
			t.Fatalf("delivery config missing %s: %s", expected, raw)
		}
	}
	var caddyConfig caddy.Config
	if err = json.Unmarshal(caddy.RemoveMetaFields(encoded), &caddyConfig); err != nil {
		t.Fatal(err)
	}
	if err = caddy.Validate(&caddyConfig); err != nil {
		t.Fatalf("Caddy rejected delivery config: %v", err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func validHTTPConfig(t *testing.T) SiteConfig {
	t.Helper()
	return SiteConfig{
		SiteID:  "site-1",
		Version: 1,
		Domains: []string{"example.com"},
		Listener: ListenerConfig{
			HTTPEnabled: true,
			HTTPPort:    freePort(t),
		},
		Origins: []OriginConfig{{Protocol: "http", Address: "origin:80"}},
	}
}

func enabledCachePolicy(t *testing.T) map[string]any {
	t.Helper()
	policy := cachePolicyWithCatchAllRule()
	data, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func cachePolicyWithCatchAllRule() cachepolicy.CachePolicy {
	policy := cachepolicy.DefaultCachePolicy()
	policy.Rules = []cachepolicy.CacheRule{{
		Name: "Default",
		TTL: cachepolicy.CacheTTL{
			DefaultSeconds: 300,
			Status:         map[string]int{"200": 300, "301": 3600, "404": 60},
			ClientSeconds:  300,
		},
		Conditions: cachepolicy.CacheConditions{
			GroupOperator: "OR",
			Groups: []cachepolicy.CacheConditionGroup{{
				Operator: "OR",
				Rules:    []cachepolicy.CacheConditionRule{{Type: "ALL"}},
			}},
		},
	}}
	return policy
}

func toMap(t *testing.T, value any) map[string]any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err = json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func validHTTPSConfig(t *testing.T) SiteConfig {
	t.Helper()
	return SiteConfig{
		SiteID:  "site-https",
		Version: 3,
		Domains: []string{"secure.example.com"},
		Listener: ListenerConfig{
			HTTPEnabled:           true,
			HTTPPort:              freePort(t),
			RedirectHTTPToHTTPS:   true,
			HTTPSEnabled:          true,
			HTTPSPort:             freePort(t),
			HTTP2Enabled:          true,
			HTTP3Enabled:          true,
			TLSMinVersion:         "TLS1_3",
			HSTSEnabled:           true,
			HSTSMaxAge:            31536000,
			HSTSIncludeSubdomains: true,
			HSTSPreload:           true,
		},
		Certificates: []CertificateConfig{{CertificatePEM: "CERT", PrivateKeyPEM: "KEY"}},
		Origins:      []OriginConfig{{Protocol: "https", Address: "origin:443"}},
	}
}

func asStringSlice(value any) []string {
	items, _ := value.([]any)
	result := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func parsedCaddyServers(t *testing.T, encoded []byte) map[string]any {
	t.Helper()
	var parsed map[string]any
	if err := json.Unmarshal(encoded, &parsed); err != nil {
		t.Fatal(err)
	}
	return parsed["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
}

func requireCaddyServer(t *testing.T, servers map[string]any, binding listenerServerKey) map[string]any {
	t.Helper()
	server, ok := servers[binding.name()].(map[string]any)
	if !ok {
		t.Fatalf("server %q missing from %#v", binding.name(), servers)
	}
	return server
}

func assertServerContainsSite(t *testing.T, server map[string]any, site SiteConfig, want bool) {
	t.Helper()
	routes, _ := server["routes"].([]any)
	wantIDPrefix := "site_" + site.SiteID + "_edge_"
	found := false
	for _, raw := range routes {
		route, _ := raw.(map[string]any)
		if id, _ := route["@id"].(string); strings.HasPrefix(id, wantIDPrefix) {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("server contains site %s = %t, want %t", site.SiteID, found, want)
	}
}

func assertServerContainsRoute(t *testing.T, server map[string]any, idPrefix string, want bool) {
	t.Helper()
	routes, _ := server["routes"].([]any)
	found := false
	for _, raw := range routes {
		route, _ := raw.(map[string]any)
		if id, _ := route["@id"].(string); strings.HasPrefix(id, idPrefix+"_edge_") {
			found = true
			break
		}
	}
	if found != want {
		t.Fatalf("server contains route %s = %t, want %t", idPrefix, found, want)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestSiteVersionReportsRotateLargeSets(t *testing.T) {
	manager := NewConfigManager("", ":0")
	for i := range edgeprotocol.MaxSiteVersions + 2 {
		manager.sites[strconv.Itoa(i)] = SiteConfig{Version: 1}
	}
	c := channelClient{configs: manager}
	first, second := c.nextSiteVersions(), c.nextSiteVersions()
	if len(first) != edgeprotocol.MaxSiteVersions || len(second) != 2 {
		t.Fatalf("batch sizes %d %d", len(first), len(second))
	}
	for id := range second {
		if _, ok := first[id]; ok {
			t.Fatalf("repeated site %s", id)
		}
	}
}
