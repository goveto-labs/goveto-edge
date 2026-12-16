package edgeagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"golang.org/x/crypto/scrypt"

	cachefs "goveto-edge/caddy/simplefs"
)

// newE2EConfigManager waits for Caddy's retiring listeners before a test
// sends traffic. With SO_REUSEPORT even a fresh connection can reach the
// old server while its asynchronous shutdown is in progress.
func newE2EConfigManager(path, defaultListen string) *ConfigManager {
	manager := NewConfigManager(path, defaultListen)
	load := manager.loadCaddy
	manager.loadCaddy = func(data []byte, force bool) error {
		var config struct {
			Apps struct {
				HTTP struct {
					Servers map[string]struct{ Listen []string }
				}
			}
		}
		if err := json.Unmarshal(data, &config); err != nil {
			return err
		}
		if err := load(data, force); err != nil {
			return err
		}
		deadline := time.Now().Add(2 * time.Second)
		for _, server := range config.Apps.HTTP.Servers {
			for _, listen := range server.Listen {
				if err := waitForSingleListener(listen, deadline); err != nil {
					return err
				}
			}
		}
		// Caddy drops its reference just before closing the underlying socket.
		time.Sleep(time.Millisecond)
		return nil
	}
	return manager
}

func waitForSingleListener(listen string, deadline time.Time) error {
	addr, err := caddy.ParseNetworkAddress(listen)
	if err != nil {
		return err
	}
	hostPort := addr.JoinHostPort(0)
	for {
		refs := caddy.ListenerUsage(addr.Network, hostPort)
		if refs == 1 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("after reload, %s has %d listener references, want 1", listen, refs)
		}
		time.Sleep(time.Millisecond)
	}
}

func newBehaviorManager(t *testing.T, defaultPort int) (*ConfigManager, string) {
	t.Helper()
	ensureAgentLogSink(t)
	root := t.TempDir()
	cacheDir := filepath.Join(root, "cache")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDir, 1<<40, 0))
	manager := newE2EConfigManager(filepath.Join(root, "sites.json"), ":"+strconv.Itoa(defaultPort))
	manager.nodeConfig = NodeConfig{
		CacheDirectory:      cacheDir,
		AutoMaxSize:         false,
		MaxSizeBytes:        128 << 20,
		MaxDiskUsagePercent: 90,
	}
	t.Cleanup(func() { _ = manager.Stop() })
	return manager, cacheDir
}

type behaviorHTTPResponse struct {
	status int
	body   []byte
	header http.Header
	proto  string
}

func requestEdgeRaw(t *testing.T, port int, host, method, path string, headers http.Header, body []byte) behaviorHTTPResponse {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 10 * time.Second,
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:"+strconv.Itoa(port)+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, vals := range headers {
		req.Header[k] = append([]string(nil), vals...)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s (host=%s): %v", method, path, host, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body for %s %s: %v", method, path, err)
	}
	return behaviorHTTPResponse{
		status: resp.StatusCode,
		body:   respBody,
		header: resp.Header.Clone(),
		proto:  resp.Proto,
	}
}

func requestEdgeHTTPS(t *testing.T, port int, host, method, path string, headers http.Header, tlsCfg *tls.Config, forceAttemptH2 bool) behaviorHTTPResponse {
	t.Helper()
	cfg := tlsCfg.Clone()
	if cfg.ServerName == "" {
		cfg.ServerName = host
	}
	transport := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		TLSClientConfig:    cfg,
		ForceAttemptHTTP2:  forceAttemptH2,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, "127.0.0.1:"+strconv.Itoa(port))
		},
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: 10 * time.Second,
	}
	req, err := http.NewRequest(method, "https://"+host+":"+strconv.Itoa(port)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	for k, vals := range headers {
		req.Header[k] = append([]string(nil), vals...)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS %s %s (host=%s): %v", method, path, host, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read HTTPS body: %v", err)
	}
	return behaviorHTTPResponse{
		status: resp.StatusCode,
		body:   respBody,
		header: resp.Header.Clone(),
		proto:  resp.Proto,
	}
}

func signedCertToConfig(cert tls.Certificate, keyPEM string) CertificateConfig {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	return CertificateConfig{
		CertificatePEM: string(certPEM),
		PrivateKeyPEM:  keyPEM,
	}
}

func signCSRWithCA(t *testing.T, ca *x509.Certificate, caKey ed25519.PrivateKey, csrPEM string, serial int64) string {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("invalid CSR PEM: %q", csrPEM)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse CSR: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("verify CSR signature: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: csr.Subject.CommonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatalf("sign CSR: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s after %s", desc, timeout)
}

type behaviorChallengeClaim struct {
	Nonce      string `json:"nonce"`
	Salt       string `json:"salt"`
	Target     string `json:"target"`
	MaxCounter uint32 `json:"max_counter"`
	ScryptN    int    `json:"scrypt_n"`
	ScryptR    int    `json:"scrypt_r"`
	ScryptP    int    `json:"scrypt_p"`
	Stateful   bool   `json:"stateful"`
}

type behaviorBrowserEnv struct {
	Version             int      `json:"v"`
	UserAgent           string   `json:"user_agent"`
	Platform            string   `json:"platform,omitempty"`
	Vendor              string   `json:"vendor,omitempty"`
	Languages           []string `json:"languages"`
	Timezone            string   `json:"timezone,omitempty"`
	Webdriver           bool     `json:"webdriver"`
	Cookies             bool     `json:"cookies"`
	Worker              bool     `json:"worker"`
	WebAssembly         bool     `json:"webassembly"`
	Crypto              bool     `json:"crypto"`
	Canvas              bool     `json:"canvas"`
	WebGL               bool     `json:"webgl"`
	WebGLVendor         string   `json:"webgl_vendor,omitempty"`
	WebGLRenderer       string   `json:"webgl_renderer,omitempty"`
	LocalStorage        bool     `json:"local_storage"`
	SessionStorage      bool     `json:"session_storage"`
	IndexedDB           bool     `json:"indexed_db"`
	HardwareConcurrency int      `json:"hardware_concurrency"`
	DeviceMemory        float64  `json:"device_memory,omitempty"`
	TouchPoints         int      `json:"touch_points"`
	ScreenWidth         int      `json:"screen_width"`
	ScreenHeight        int      `json:"screen_height"`
	ColorDepth          int      `json:"color_depth"`
	OuterWidth          int      `json:"outer_width"`
	OuterHeight         int      `json:"outer_height"`
	AutomationSignals   []string `json:"automation_signals"`
	NativeTampering     []string `json:"native_tampering"`
}

type behaviorChallengeSolution struct {
	Counter     uint32             `json:"counter"`
	Key         string             `json:"key"`
	Environment behaviorBrowserEnv `json:"environment"`
}

var captchaTokenRegex = regexp.MustCompile(`data-token="([^"]+)"`)

func extractCaptchaToken(t *testing.T, htmlBody string) (string, behaviorChallengeClaim) {
	t.Helper()
	matches := captchaTokenRegex.FindStringSubmatch(htmlBody)
	if len(matches) != 2 {
		// Fallback: look for any base64url.base64url token containing `"kind":"challenge"`
		for _, candidate := range regexp.MustCompile(`[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{30,}`).FindAllString(htmlBody, -1) {
			parts := strings.Split(candidate, ".")
			if len(parts) != 2 {
				continue
			}
			raw, err := base64.RawURLEncoding.DecodeString(parts[0])
			if err != nil || !strings.Contains(string(raw), `"challenge"`) {
				continue
			}
			var claim behaviorChallengeClaim
			if json.Unmarshal(raw, &claim) == nil && claim.Nonce != "" {
				return candidate, claim
			}
		}
		t.Fatalf("failed to extract CAPTCHA token from page (len=%d)", len(htmlBody))
	}
	token := matches[1]
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("unexpected token format: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode token payload: %v", err)
	}
	var claim behaviorChallengeClaim
	if err := json.Unmarshal(raw, &claim); err != nil {
		t.Fatalf("unmarshal challenge claim: %v", err)
	}
	return token, claim
}

func solvePoWChallenge(t *testing.T, claim behaviorChallengeClaim, userAgent string, mutateEnv func(*behaviorBrowserEnv)) string {
	t.Helper()
	nonce, err := base64.RawURLEncoding.DecodeString(claim.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := base64.RawURLEncoding.DecodeString(claim.Salt)
	if err != nil {
		t.Fatal(err)
	}
	target, err := base64.RawURLEncoding.DecodeString(claim.Target)
	if err != nil {
		t.Fatal(err)
	}
	domain := []byte("goveto-edge/waf-scrypt/v3\x00")
	password := make([]byte, len(domain)+len(nonce)+4)
	copy(password, domain)
	copy(password[len(domain):], nonce)

	var solvedCounter uint32
	var solvedKey []byte
	for counter := uint32(0); counter <= claim.MaxCounter; counter++ {
		binary.BigEndian.PutUint32(password[len(password)-4:], counter)
		key, err := scrypt.Key(password, salt, claim.ScryptN, claim.ScryptR, claim.ScryptP, 32)
		if err != nil {
			t.Fatal(err)
		}
		if hmac.Equal(key[:len(target)], target) {
			solvedCounter = counter
			solvedKey = key
			break
		}
	}
	if solvedKey == nil {
		t.Fatalf("could not solve PoW challenge up to max_counter=%d", claim.MaxCounter)
	}

	env := behaviorBrowserEnv{
		Version:             1,
		UserAgent:           userAgent,
		Platform:            "MacIntel",
		Vendor:              "Google Inc.",
		Languages:           []string{"en-US", "en"},
		Timezone:            "UTC",
		Webdriver:           false,
		Cookies:             true,
		Worker:              true,
		WebAssembly:         true,
		Crypto:              true,
		Canvas:              true,
		WebGL:               true,
		WebGLVendor:         "Apple",
		WebGLRenderer:       "Apple GPU",
		LocalStorage:        true,
		SessionStorage:      true,
		IndexedDB:           true,
		HardwareConcurrency: 8,
		DeviceMemory:        8,
		TouchPoints:         0,
		ScreenWidth:         1920,
		ScreenHeight:        1080,
		ColorDepth:          24,
		OuterWidth:          1440,
		OuterHeight:         900,
	}
	if mutateEnv != nil {
		mutateEnv(&env)
	}
	solution := behaviorChallengeSolution{
		Counter:     solvedCounter,
		Key:         base64.RawURLEncoding.EncodeToString(solvedKey),
		Environment: env,
	}
	encoded, err := json.Marshal(solution)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func testRedisURL() string {
	if v := os.Getenv("EDGE_AGENT_TEST_REDIS_URL"); v != "" {
		return v
	}
	return os.Getenv("EDGE_AGENT_REDIS_URL")
}
