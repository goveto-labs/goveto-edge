package edgeagent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"goveto-edge/internal/testorigin"
)

func TestBehaviorListenerTLSProtocolsHSTSRedirectAndIdentity(t *testing.T) {
	var originHits atomic.Int32
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Server", "LeakyOrigin/1.0")
		w.Header().Set("Via", "1.1 upstream-proxy")
		w.Header().Set("X-Origin-Path", r.URL.RequestURI())
		_, _ = w.Write([]byte("ok:" + r.Host))
	}))
	defer origin.Close()

	caCert, caKey, _ := createTestCertificateAuthority(t)
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	certA, keyA := createSignedCertificate(t, caCert, caKey, "tls13.example.test", true)
	certB, keyB := createSignedCertificate(t, caCert, caKey, "tls12.example.test", true)

	httpPort := freePort(t)
	httpsPort := freePort(t)
	httpsH1OnlyPort := freePort(t)
	manager, _ := newBehaviorManager(t, httpPort)

	// Site A: HTTP->HTTPS redirect (custom port), TLS 1.3 min, H2 + H3, HSTS full flags.
	siteA := SiteConfig{
		SiteID:  "site-tls13-h3",
		Version: 1,
		Domains: []string{"tls13.example.test"},
		Listener: ListenerConfig{
			HTTPEnabled:           true,
			HTTPPort:              httpPort,
			RedirectHTTPToHTTPS:   true,
			HTTPSEnabled:          true,
			HTTPSPort:             httpsPort,
			HTTP2Enabled:          true,
			HTTP3Enabled:          true,
			TLSMinVersion:         "TLS1_3",
			HSTSEnabled:           true,
			HSTSMaxAge:            31536000,
			HSTSIncludeSubdomains: true,
			HSTSPreload:           true,
		},
		Certificates: []CertificateConfig{signedCertToConfig(certA, keyA)},
		Origins:      []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
	}
	if err := manager.ApplySite(siteA); err != nil {
		t.Fatalf("apply siteA: %v", err)
	}

	// Site B: TLS 1.2 allowed, H1-only HTTPS on a separate port, sharing SNI verification.
	siteB := SiteConfig{
		SiteID:  "site-tls12-h1",
		Version: 1,
		Domains: []string{"tls12.example.test"},
		Listener: ListenerConfig{
			HTTPEnabled:   false,
			HTTPSEnabled:  true,
			HTTPSPort:     httpsH1OnlyPort,
			HTTP2Enabled:  false,
			HTTP3Enabled:  false,
			TLSMinVersion: "TLS1_2",
		},
		Certificates: []CertificateConfig{signedCertToConfig(certB, keyB)},
		Origins:      []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
	}
	if err := manager.ApplySite(siteB); err != nil {
		t.Fatalf("apply siteB: %v", err)
	}

	t.Run("http_redirect_preserves_custom_port_and_uri", func(t *testing.T) {
		resp := requestEdgeRaw(t, httpPort, "tls13.example.test", http.MethodGet, "/docs/page?lang=en", nil, nil)
		if resp.status != http.StatusMovedPermanently {
			t.Fatalf("status=%d want 301", resp.status)
		}
		wantLoc := "https://tls13.example.test:" + strconv.Itoa(httpsPort) + "/docs/page?lang=en"
		if got := resp.header.Get("Location"); got != wantLoc {
			t.Fatalf("Location=%q want %q", got, wantLoc)
		}
		if resp.header.Get("Server") != "" || resp.header.Get("Via") != "" {
			t.Fatalf("identity headers leaked on redirect: Server=%q Via=%q", resp.header.Get("Server"), resp.header.Get("Via"))
		}
	})

	t.Run("public_purge_rejected_on_http_and_https", func(t *testing.T) {
		before := originHits.Load()
		httpResp := requestEdgeRaw(t, httpPort, "tls13.example.test", "PURGE", "/asset.js", nil, nil)
		if httpResp.status != http.StatusMethodNotAllowed {
			t.Fatalf("HTTP PURGE status=%d want 405", httpResp.status)
		}
		httpsResp := requestEdgeHTTPS(t, httpsPort, "tls13.example.test", "PURGE", "/asset.js", nil, &tls.Config{
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
		}, true)
		if httpsResp.status != http.StatusMethodNotAllowed {
			t.Fatalf("HTTPS PURGE status=%d want 405", httpsResp.status)
		}
		if originHits.Load() != before {
			t.Fatal("PURGE was unexpectedly forwarded to origin")
		}
	})

	t.Run("unmatched_host_404_and_identity_stripped", func(t *testing.T) {
		resp := requestEdgeRaw(t, httpPort, "unknown.example.test", http.MethodGet, "/", nil, nil)
		if resp.status != http.StatusNotFound || string(resp.body) != "site host not configured\n" {
			t.Fatalf("unmatched host status=%d body=%q", resp.status, resp.body)
		}
		if resp.header.Get("Server") != "" || resp.header.Get("Via") != "" {
			t.Fatalf("identity headers leaked on 404: Server=%q Via=%q", resp.header.Get("Server"), resp.header.Get("Via"))
		}
	})

	t.Run("tls13_enforced_rejects_tls12_and_negotiates_h2_with_hsts", func(t *testing.T) {
		// TLS 1.2 handshake must fail against TLS1_3 site.
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:"+strconv.Itoa(httpsPort), &tls.Config{
			ServerName: "tls13.example.test",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
		})
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected TLS 1.2 handshake to be rejected on TLS1_3 site")
		}

		// TLS 1.3 + HTTP/2 must succeed, set HSTS, and strip Server/Via from origin.
		resp := requestEdgeHTTPS(t, httpsPort, "tls13.example.test", http.MethodGet, "/hello?a=1", nil, &tls.Config{
			ServerName: "tls13.example.test",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
		}, true)
		if resp.status != http.StatusOK || resp.proto != "HTTP/2.0" {
			t.Fatalf("HTTPS H2 status=%d proto=%q body=%q", resp.status, resp.proto, resp.body)
		}
		wantHSTS := "max-age=31536000; includeSubDomains; preload"
		if got := resp.header.Get("Strict-Transport-Security"); got != wantHSTS {
			t.Fatalf("HSTS=%q want %q", got, wantHSTS)
		}
		if resp.header.Get("Server") != "" || resp.header.Get("Via") != "" {
			t.Fatalf("Server/Via leaked: Server=%q Via=%q", resp.header.Get("Server"), resp.header.Get("Via"))
		}
	})

	t.Run("http3_quic_negotiation", func(t *testing.T) {
		h3Transport := &http3.Transport{
			TLSClientConfig: &tls.Config{
				ServerName: "tls13.example.test",
				RootCAs:    roots,
				MinVersion: tls.VersionTLS13,
			},
			Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, "127.0.0.1:"+strconv.Itoa(httpsPort), tlsCfg, cfg)
			},
		}
		defer h3Transport.Close()
		client := &http.Client{Transport: h3Transport, Timeout: 5 * time.Second}
		req, err := http.NewRequest(http.MethodGet, "https://tls13.example.test:"+strconv.Itoa(httpsPort)+"/h3-check", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTP/3 request failed: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || resp.Proto != "HTTP/3.0" || !strings.HasPrefix(string(body), "ok:") {
			t.Fatalf("HTTP/3 response status=%d proto=%q body=%q", resp.StatusCode, resp.Proto, body)
		}
	})

	t.Run("tls12_allowed_and_h1_only_when_h2_disabled", func(t *testing.T) {
		resp := requestEdgeHTTPS(t, httpsH1OnlyPort, "tls12.example.test", http.MethodGet, "/h1", nil, &tls.Config{
			ServerName: "tls12.example.test",
			RootCAs:    roots,
			MinVersion: tls.VersionTLS12,
			MaxVersion: tls.VersionTLS12,
			NextProtos: []string{"h2", "http/1.1"},
		}, true)
		if resp.status != http.StatusOK || resp.proto != "HTTP/1.1" {
			t.Fatalf("TLS12 H1-only status=%d proto=%q", resp.status, resp.proto)
		}
		if resp.header.Get("Strict-Transport-Security") != "" {
			t.Fatalf("unexpected HSTS header on non-HSTS site: %q", resp.header.Get("Strict-Transport-Security"))
		}
	})
}

func TestBehaviorListenerACMEChallengePrecedesRedirect(t *testing.T) {
	// Keep the production HTTP-01 binding in the rendered config. If port 80
	// is unavailable, remap just that listener at the test loader boundary.
	httpPort := 80
	probe, err := net.Listen("tcp", "127.0.0.1:80")
	if err != nil {
		httpPort = freePort(t)
		t.Logf("testing HTTP-01 routing on loopback port %d: %v", httpPort, err)
	} else {
		_ = probe.Close()
	}

	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("origin"))
	}))
	defer origin.Close()

	caCert, caKey, _ := createTestCertificateAuthority(t)
	cert, key := createSignedCertificate(t, caCert, caKey, "acme.example.test", true)
	httpsPort := freePort(t)
	manager, _ := newBehaviorManager(t, 80)
	manager.defaultListen = "127.0.0.1:80"
	if httpPort != 80 {
		load := manager.loadCaddy
		manager.loadCaddy = func(data []byte, force bool) error {
			original := []byte(`"listen":["tcp/127.0.0.1:80"]`)
			if bytes.Count(data, original) != 1 {
				t.Fatal("expected exactly one HTTP-01 listener on port 80")
			}
			replacement := []byte(`"listen":["tcp/127.0.0.1:` + strconv.Itoa(httpPort) + `"]`)
			return load(bytes.Replace(data, original, replacement, 1), force)
		}
	}

	site := SiteConfig{
		SiteID:  "site-acme",
		Version: 1,
		Domains: []string{"acme.example.test"},
		Listener: ListenerConfig{
			HTTPEnabled:         true,
			HTTPPort:            80,
			RedirectHTTPToHTTPS: true,
			HTTPSEnabled:        true,
			HTTPSPort:           httpsPort,
		},
		Certificates:   []CertificateConfig{signedCertToConfig(cert, key)},
		ACMEChallenges: []ACMEChallengeConfig{{Domain: "acme.example.test", Token: "tok123", KeyAuth: "tok123.thumbprint"}},
		Origins:        []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
	}
	if err := manager.ApplySite(site); err != nil {
		t.Fatalf("apply ACME site: %v", err)
	}

	acmeResp := requestEdgeRaw(t, httpPort, "acme.example.test", http.MethodGet, "/.well-known/acme-challenge/tok123", nil, nil)
	if acmeResp.status != http.StatusOK || string(acmeResp.body) != "tok123.thumbprint" {
		t.Fatalf("ACME response status=%d body=%q", acmeResp.status, acmeResp.body)
	}
	normalResp := requestEdgeRaw(t, httpPort, "acme.example.test", http.MethodGet, "/normal", nil, nil)
	if normalResp.status != http.StatusMovedPermanently {
		t.Fatalf("non-ACME path should still redirect 301, got %d", normalResp.status)
	}
}
