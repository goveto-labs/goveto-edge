package origingovernance

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"

	"goveto-edge/internal/clientip"
	"goveto-edge/internal/outboundhttp"
)

type HTTPTransport struct {
	reverseproxy.HTTPTransport
	SiteID               string `json:"site_id"`
	UnhealthyStatus      []int  `json:"unhealthy_status,omitempty"`
	ClientCertificatePEM string `json:"client_certificate_pem,omitempty"`
	ClientPrivateKeyPEM  string `json:"client_private_key_pem,omitempty"`

	temporaryDirectory string
}

func init() { caddy.RegisterModule(HTTPTransport{}) }

func (HTTPTransport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.reverse_proxy.transport.goveto_http", New: func() caddy.Module { return new(HTTPTransport) }}
}

func (t *HTTPTransport) Provision(ctx caddy.Context) error {
	if (t.ClientCertificatePEM == "") != (t.ClientPrivateKeyPEM == "") {
		return fmt.Errorf("client certificate and private key must be configured together")
	}
	if t.ClientCertificatePEM != "" {
		if _, err := tls.X509KeyPair([]byte(t.ClientCertificatePEM), []byte(t.ClientPrivateKeyPEM)); err != nil {
			return fmt.Errorf("parse origin mTLS key pair: %w", err)
		}
		directory, err := os.MkdirTemp("", "goveto-origin-mtls-")
		if err != nil {
			return err
		}
		t.temporaryDirectory = directory
		certificatePath := filepath.Join(directory, "client.crt")
		privateKeyPath := filepath.Join(directory, "client.key")
		if err = os.WriteFile(certificatePath, []byte(t.ClientCertificatePEM), 0600); err != nil {
			_ = os.RemoveAll(directory)
			return err
		}
		if err = os.WriteFile(privateKeyPath, []byte(t.ClientPrivateKeyPEM), 0600); err != nil {
			_ = os.RemoveAll(directory)
			return err
		}
		if t.TLS == nil {
			t.TLS = new(reverseproxy.TLSConfig)
		}
		t.TLS.ClientCertificateFile = certificatePath
		t.TLS.ClientCertificateKeyFile = privateKeyPath
	}
	if slices.Contains(t.Versions, "3") || t.ProxyProtocol != "" || (t.TLS != nil && strings.Contains(t.TLS.ServerName, "{")) {
		_ = os.RemoveAll(t.temporaryDirectory)
		return fmt.Errorf("origin requires a policy-controlled TCP transport")
	}
	if err := t.HTTPTransport.Provision(ctx); err != nil {
		_ = os.RemoveAll(t.temporaryDirectory)
		return err
	}
	t.Transport.Proxy = nil
	t.Transport.DialContext = t.dialOrigin
	return nil
}

var testOrigins sync.Map

// RegisterTestOrigin scopes a test fixture to the exact socket it owns.
// There is no configuration or request field for registering an exception.
func RegisterTestOrigin(listener net.Listener) func() {
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !testing.Testing() || !ok || !addr.IP.IsLoopback() {
		panic("expected loopback test listener")
	}
	key := addr.String()
	testOrigins.Store(key, listener)
	return func() { testOrigins.CompareAndDelete(key, listener) }
}

// Validate each connection, including health checks and path-specific pools.
// Use the same resolved address for validation and connection.
func (t *HTTPTransport) dialOrigin(ctx context.Context, network, address string) (net.Conn, error) {
	if info, ok := reverseproxy.GetDialInfo(ctx); ok {
		network, address = info.Network, info.Address
	}
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("invalid origin network")
	}
	if t.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(t.DialTimeout))
		defer cancel()
	}
	dial := outboundhttp.NewOriginPolicy().DialContext
	if _, ok := testOrigins.Load(address); testing.Testing() && ok {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, network, address)
	if err != nil {
		return nil, reverseproxy.NewDialError(err)
	}
	return &originConn{conn, time.Duration(t.ReadTimeout), time.Duration(t.WriteTimeout)}, nil
}

type originConn struct {
	net.Conn
	readTimeout, writeTimeout time.Duration
}

func (c *originConn) Read(b []byte) (int, error) {
	if c.readTimeout > 0 {
		if err := c.SetReadDeadline(time.Now().Add(c.readTimeout)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Read(b)
}

func (c *originConn) Write(b []byte) (int, error) {
	if c.writeTimeout > 0 {
		if err := c.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(b)
}

// Set the client identity at the final hop, after Caddy header operations
// and on every retry. Alternate proxy headers must not carry client input.
func originRequest(request *http.Request) *http.Request {
	// The reverse proxy can reuse the original request for another attempt.
	request = request.Clone(request.Context())
	ip, ok := request.Context().Value(clientAddressKey{}).(netip.Addr)
	if !ok {
		ip = clientip.Resolve(request, nil)
	}
	stripClientHeaders(request.Header)
	stripClientHeaders(request.Trailer)
	if ip.IsValid() {
		value := ip.String()
		request.Header.Set("X-Forwarded-For", value)
		request.Header.Set("X-Real-IP", value)
	}
	return request
}

func stripClientHeaders(headers http.Header) {
	for name := range headers {
		// Some origin servers map underscores and hyphens to the same variable.
		switch http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-")) {
		case "X-Forwarded-For", "X-Real-Ip", "Forwarded", "True-Client-Ip", "Cf-Connecting-Ip",
			"Cf-Connecting-Ipv6", "Cf-Pseudo-Ipv4", "X-Client-Ip", "Client-Ip", "X-Cluster-Client-Ip",
			"X-Original-Forwarded-For", "X-Forwarded", "Forwarded-For", "X-Proxyuser-Ip",
			"Fastly-Client-Ip", "X-Envoy-External-Address", "X-Azure-Clientip", "X-Appengine-User-Ip":
			delete(headers, name)
		}
	}
}

func (t *HTTPTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	request = originRequest(request)
	enabled := benchmarkObservabilityEnabled.Load()
	var start time.Time
	if enabled {
		start = time.Now()
	}
	response, err := t.HTTPTransport.RoundTrip(request)
	if response != nil {
		response.Header.Del("X-Goveto-Origin-Content-Length")
		response.Header.Del("X-Goveto-Origin-Method")
	}
	if enabled {
		if replacer, ok := request.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer); ok {
			if value, found := replacer.Get("goveto.origin.metric"); found {
				failed := err != nil || responseHasStatus(response, t.UnhealthyStatus)
				if state, ok := value.(*metricState); ok {
					observeState(state, time.Since(start), failed)
				}
			}
		}
	}
	return response, err
}

func responseHasStatus(response *http.Response, statuses []int) bool {
	if response == nil {
		return false
	}
	for _, status := range statuses {
		if response.StatusCode == status {
			return true
		}
	}
	return false
}

func (t *HTTPTransport) Cleanup() error {
	err := t.HTTPTransport.Cleanup()
	if removeErr := os.RemoveAll(t.temporaryDirectory); err == nil {
		err = removeErr
	}
	return err
}

var (
	_ caddy.Module       = (*HTTPTransport)(nil)
	_ caddy.Provisioner  = (*HTTPTransport)(nil)
	_ caddy.CleanerUpper = (*HTTPTransport)(nil)
	_ http.RoundTripper  = (*HTTPTransport)(nil)
)
