package edgeagent

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

func TestBehaviorDeliveryMaintenanceRedirectsRewritesCORSHeadersPrefixAndErrorPages(t *testing.T) {
	var originHits atomic.Int32
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		switch r.URL.Path {
		case "/v2/origin-error":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("raw origin 404"))
			return
		case "/v2/origin-500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("raw origin 500"))
			return
		}
		w.Header().Set("X-Remove-Resp", "secret")
		w.Header().Set("X-Set-Resp", "old-val")
		w.Header().Set("X-Add-Resp", "orig")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"uri":          r.URL.RequestURI(),
			"x_set_req":    r.Header.Get("X-Set-Req"),
			"x_add_req":    r.Header.Values("X-Add-Req"),
			"x_delete_req": r.Header.Get("X-Delete-Req"),
			"via":          r.Header.Get("Via"),
		})
	}))
	defer origin.Close()

	// Closed port for testing edge 502 error_pages route
	deadPort := freePort(t)

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)

	delivery := policy.DefaultDeliveryPolicy()
	delivery.Redirects = []policy.RedirectRule{
		{Path: "/old-home", Location: "/new-home", Status: http.StatusMovedPermanently},
		{Path: "/external", Location: "https://target.example.test/landing", Status: http.StatusTemporaryRedirect},
	}
	delivery.Rewrites = []policy.RewriteRule{
		{Path: "/alias", Replacement: "/rewritten"},
	}
	delivery.CORS = policy.CORSConfig{
		Enabled:          true,
		AllowOrigins:     []string{"https://app.example.test", "https://admin.example.test"},
		AllowMethods:     []string{http.MethodGet, http.MethodPost},
		AllowHeaders:     []string{"Authorization", "X-Custom"},
		ExposeHeaders:    []string{"X-Exposed"},
		AllowCredentials: true,
		MaxAgeSeconds:    600,
	}
	delivery.RequestHeaders = []policy.HeaderRule{
		{Operation: "SET", Name: "X-Set-Req", Value: "injected"},
		{Operation: "ADD", Name: "X-Add-Req", Value: "added-by-edge"},
		{Operation: "DELETE", Name: "X-Delete-Req"},
	}
	delivery.ResponseHeaders = []policy.HeaderRule{
		{Operation: "SET", Name: "X-Set-Resp", Value: "overridden"},
		{Operation: "ADD", Name: "X-Add-Resp", Value: "edge-extra"},
		{Operation: "DELETE", Name: "X-Remove-Resp"},
	}
	delivery.OriginPrefix = "/v2"
	delivery.ErrorPages = []policy.ErrorPage{
		{Statuses: []int{http.StatusNotFound, http.StatusInternalServerError}, ContentType: "text/html; charset=utf-8", Body: "<h1>Custom Origin Error</h1>"},
		{Statuses: []int{http.StatusBadGateway}, ContentType: "application/json", Body: `{"error":"custom-502"}`},
	}
	delivery.OriginPools = []policy.PathOriginPool{
		{
			Name:    "dead-pool",
			Paths:   []string{"/dead/*"},
			Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: "127.0.0.1:" + strconv.Itoa(deadPort)}},
		},
	}

	site := SiteConfig{
		SiteID:   "site-delivery",
		Version:  1,
		Domains:  []string{"delivery.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		OriginPolicy: edgeprotocol.OriginPolicyConfig{
			TimeoutMS: 2000,
			Retry:     edgeprotocol.OriginRetryConfig{Retries: 0, TryDurationMS: 0, TryIntervalMS: 0},
		},
		Delivery: toMap(t, delivery),
	}
	if err := manager.ApplySite(site); err != nil {
		t.Fatalf("apply delivery site: %v", err)
	}

	t.Run("redirects", func(t *testing.T) {
		r1 := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/old-home", nil, nil)
		if r1.status != http.StatusMovedPermanently || r1.header.Get("Location") != "/new-home" {
			t.Fatalf("r1 status=%d loc=%q", r1.status, r1.header.Get("Location"))
		}
		r2 := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/external", nil, nil)
		if r2.status != http.StatusTemporaryRedirect || r2.header.Get("Location") != "https://target.example.test/landing" {
			t.Fatalf("r2 status=%d loc=%q", r2.status, r2.header.Get("Location"))
		}
	})

	t.Run("cors_preflight_and_actual_requests", func(t *testing.T) {
		pre := requestEdgeRaw(t, port, "delivery.example.test", http.MethodOptions, "/api", http.Header{
			"Origin":                        {"https://admin.example.test"},
			"Access-Control-Request-Method": {"POST"},
		}, nil)
		if pre.status != http.StatusNoContent {
			t.Fatalf("preflight status=%d", pre.status)
		}
		if pre.header.Get("Access-Control-Allow-Origin") != "https://admin.example.test" ||
			pre.header.Get("Access-Control-Allow-Credentials") != "true" ||
			pre.header.Get("Access-Control-Max-Age") != "600" ||
			!strings.Contains(pre.header.Get("Access-Control-Allow-Methods"), "POST") ||
			!strings.Contains(pre.header.Get("Access-Control-Allow-Headers"), "Authorization") ||
			pre.header.Get("Access-Control-Expose-Headers") != "X-Exposed" ||
			pre.header.Get("Vary") != "Origin" {
			t.Fatalf("unexpected preflight CORS headers: %v", pre.header)
		}

		// Allowed origin on actual GET
		allowed := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/items", http.Header{
			"Origin": {"https://app.example.test"},
		}, nil)
		if allowed.status != http.StatusOK || allowed.header.Get("Access-Control-Allow-Origin") != "https://app.example.test" {
			t.Fatalf("allowed actual CORS status=%d headers=%v", allowed.status, allowed.header)
		}

		// Disallowed origin must NOT receive Access-Control-Allow-Origin
		disallowed := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/items", http.Header{
			"Origin": {"https://evil.example.test"},
		}, nil)
		if disallowed.status != http.StatusOK || disallowed.header.Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("disallowed origin unexpectedly got CORS headers: %v", disallowed.header)
		}
	})

	t.Run("rewrite_origin_prefix_and_header_rules", func(t *testing.T) {
		resp := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/alias?k=v&n=2", http.Header{
			"X-Set-Req":    {"client-old"},
			"X-Add-Req":    {"client-val"},
			"X-Delete-Req": {"should-vanish"},
			"Via":          {"1.1 client-proxy"},
		}, nil)
		if resp.status != http.StatusOK {
			t.Fatalf("status=%d body=%q", resp.status, resp.body)
		}
		var echoed struct {
			URI        string   `json:"uri"`
			XSetReq    string   `json:"x_set_req"`
			XAddReq    []string `json:"x_add_req"`
			XDeleteReq string   `json:"x_delete_req"`
			Via        string   `json:"via"`
		}
		if err := json.Unmarshal(resp.body, &echoed); err != nil {
			t.Fatalf("decode echoed json: %v body=%q", err, resp.body)
		}
		// Rewrite replaces URI with /rewritten, then OriginPrefix prepends /v2
		if !strings.HasPrefix(echoed.URI, "/v2/rewritten") {
			t.Fatalf("origin received uri=%q want prefix /v2/rewritten", echoed.URI)
		}
		if echoed.XSetReq != "injected" || echoed.XDeleteReq != "" || echoed.Via != "" {
			t.Fatalf("request header manipulation failed: %+v", echoed)
		}
		if !strings.Contains(strings.Join(echoed.XAddReq, ","), "added-by-edge") {
			t.Fatalf("X-Add-Req missing added value: %v", echoed.XAddReq)
		}
		if resp.header.Get("X-Set-Resp") != "overridden" || resp.header.Get("X-Remove-Resp") != "" {
			t.Fatalf("response header manipulation failed: %v", resp.header)
		}
		if !strings.Contains(strings.Join(resp.header.Values("X-Add-Resp"), ","), "edge-extra") {
			t.Fatalf("X-Add-Resp missing edge-extra: %v", resp.header.Values("X-Add-Resp"))
		}

		// Non-rewritten path preserves query string with OriginPrefix
		qResp := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/catalog?page=3&sort=asc", nil, nil)
		if err := json.Unmarshal(qResp.body, &echoed); err != nil {
			t.Fatal(err)
		}
		if echoed.URI != "/v2/catalog?page=3&sort=asc" {
			t.Fatalf("origin prefix + query uri=%q want /v2/catalog?page=3&sort=asc", echoed.URI)
		}
	})

	t.Run("custom_error_pages_for_origin_and_edge_errors", func(t *testing.T) {
		r404 := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/origin-error", nil, nil)
		if r404.status != http.StatusNotFound || string(r404.body) != "<h1>Custom Origin Error</h1>" ||
			r404.header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Fatalf("custom origin 404 failed: status=%d ct=%q body=%q", r404.status, r404.header.Get("Content-Type"), r404.body)
		}
		r500 := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/origin-500", nil, nil)
		if r500.status != http.StatusInternalServerError || string(r500.body) != "<h1>Custom Origin Error</h1>" {
			t.Fatalf("custom origin 500 failed: status=%d body=%q", r500.status, r500.body)
		}
		r502 := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/dead/down", nil, nil)
		if r502.status != http.StatusBadGateway || string(r502.body) != `{"error":"custom-502"}` ||
			r502.header.Get("Content-Type") != "application/json" {
			t.Fatalf("custom edge 502 failed: status=%d ct=%q body=%q", r502.status, r502.header.Get("Content-Type"), r502.body)
		}
	})

	t.Run("maintenance_mode_short_circuits_all_traffic", func(t *testing.T) {
		delivery.Maintenance = policy.MaintenanceConfig{
			Enabled:     true,
			Status:      http.StatusServiceUnavailable,
			ContentType: "text/plain; charset=utf-8",
			Body:        "scheduled maintenance",
		}
		site.Version = 2
		site.Delivery = toMap(t, delivery)
		if err := manager.ApplySite(site); err != nil {
			t.Fatalf("apply maintenance mode: %v", err)
		}
		before := originHits.Load()
		resp := requestEdgeRaw(t, port, "delivery.example.test", http.MethodGet, "/anything", nil, nil)
		if resp.status != http.StatusServiceUnavailable || string(resp.body) != "scheduled maintenance" ||
			resp.header.Get("Retry-After") != "300" || resp.header.Get("Content-Type") != "text/plain; charset=utf-8" {
			t.Fatalf("maintenance response unexpected: status=%d headers=%v body=%q", resp.status, resp.header, resp.body)
		}
		if originHits.Load() != before {
			t.Fatal("origin received traffic during maintenance mode")
		}
	})
}

func TestBehaviorDeliveryProtocolGatingAndLiveUpgrades(t *testing.T) {
	// h2c-capable origin that handles normal HTTP, gRPC content-type, and raw WebSocket 101 upgrades.
	h2Handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: test\r\n\r\n")
			_ = rw.Flush()
			return
		}
		if strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("X-Proto-Seen", r.Proto)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("grpc-ok"))
			return
		}
		_, _ = w.Write([]byte("http-ok:" + r.Header.Get("Upgrade")))
	})
	origin := testorigin.NewServer(t, h2c.NewHandler(h2Handler, &http2.Server{}))
	defer origin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)

	applyProtocols := func(version uint64, proto policy.ProtocolConfig) {
		t.Helper()
		delivery := policy.DefaultDeliveryPolicy()
		delivery.Protocols = proto
		site := SiteConfig{
			SiteID:   "site-proto",
			Version:  version,
			Domains:  []string{"proto.example.test"},
			Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
			Delivery: toMap(t, delivery),
		}
		if err := manager.ApplySite(site); err != nil {
			t.Fatalf("apply protocols v%d: %v", version, err)
		}
	}

	// Matrix 1: WebSocket=true, HTTPUpgrade=false, GRPC=false
	applyProtocols(1, policy.ProtocolConfig{WebSocket: true, HTTPUpgrade: false, GRPC: false})

	grpcRejected := requestEdgeRaw(t, port, "proto.example.test", http.MethodPost, "/pkg.Svc/Call", http.Header{
		"Content-Type": {"application/grpc"},
	}, []byte{})
	if grpcRejected.status != http.StatusUpgradeRequired {
		t.Fatalf("disabled gRPC status=%d want 426", grpcRejected.status)
	}
	otherUpgradeRejected := requestEdgeRaw(t, port, "proto.example.test", http.MethodGet, "/stream", http.Header{
		"Connection": {"Upgrade"},
		"Upgrade":    {"custom-proto"},
	}, nil)
	if otherUpgradeRejected.status != http.StatusUpgradeRequired {
		t.Fatalf("disabled HTTPUpgrade status=%d want 426", otherUpgradeRejected.status)
	}
	// Real WebSocket handshake must succeed (101)
	wsConn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = wsConn.Write([]byte("GET /ws HTTP/1.1\r\nHost: proto.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"))
	_ = wsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	wsLine, err := bufio.NewReader(wsConn).ReadString('\n')
	_ = wsConn.Close()
	if err != nil || !strings.Contains(wsLine, "101") {
		t.Fatalf("expected WebSocket 101 upgrade, got line=%q err=%v", wsLine, err)
	}

	// Matrix 2: WebSocket=false, HTTPUpgrade=true, GRPC=true
	applyProtocols(2, policy.ProtocolConfig{WebSocket: false, HTTPUpgrade: true, GRPC: true})

	wsRejected := requestEdgeRaw(t, port, "proto.example.test", http.MethodGet, "/ws", http.Header{
		"Connection": {"Upgrade"},
		"Upgrade":    {"WebSocket"},
	}, nil)
	if wsRejected.status != http.StatusUpgradeRequired {
		t.Fatalf("disabled WebSocket status=%d want 426", wsRejected.status)
	}
	grpcAllowed := requestEdgeRaw(t, port, "proto.example.test", http.MethodPost, "/pkg.Svc/Call", http.Header{
		"Content-Type": {"application/grpc"},
	}, []byte{})
	if grpcAllowed.status != http.StatusOK || string(grpcAllowed.body) != "grpc-ok" {
		t.Fatalf("enabled gRPC failed: status=%d body=%q", grpcAllowed.status, grpcAllowed.body)
	}
}

func TestBehaviorDeliveryOriginPoolsCookieSplitAndHTTPSPool(t *testing.T) {
	defaultOrigin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "default")
	}))
	defer defaultOrigin.Close()

	apiOrigin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "api-v1")
	}))
	defer apiOrigin.Close()

	// HTTPS mTLS origin for beta cookie split pool
	caCert, caKey, caPEM := createTestCertificateAuthority(t)
	srvCert, _ := createSignedCertificate(t, caCert, caKey, "beta.origin.internal", true)
	cliCert, cliKeyPEM := createSignedCertificate(t, caCert, caKey, "edge-node", false)
	cliPool := x509.NewCertPool()
	cliPool.AddCert(caCert)

	betaOrigin := testorigin.NewUnstartedServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.ServerName != "beta.origin.internal" || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "missing mTLS", http.StatusForbidden)
			return
		}
		_, _ = io.WriteString(w, "api-beta-https")
	}))
	betaOrigin.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    cliPool,
	}
	betaOrigin.StartTLS()
	defer betaOrigin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)

	delivery := policy.DefaultDeliveryPolicy()
	delivery.OriginPools = []policy.PathOriginPool{
		{
			Name:    "api-beta",
			Paths:   []string{"/api/*"},
			Origins: []policy.DeliveryOrigin{{Protocol: "https", Address: betaOrigin.Listener.Addr().String()}},
		},
		{
			Name:    "api-main",
			Paths:   []string{"/api/*"},
			Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: strings.TrimPrefix(apiOrigin.URL, "http://")}},
		},
	}
	delivery.Splits = []policy.TrafficSplitRule{
		{Name: "beta-cookie", Pool: "api-beta", CookieName: "release", Value: "beta"},
	}

	site := SiteConfig{
		SiteID:   "site-pools",
		Version:  1,
		Domains:  []string{"pools.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(defaultOrigin.URL, "http://")}},
		OriginPolicy: edgeprotocol.OriginPolicyConfig{
			TimeoutMS: 3000,
			Transport: edgeprotocol.OriginTransportConfig{
				TLSServerName:           "beta.origin.internal",
				TLSRootCAPEM:            []string{caPEM},
				TLSClientCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliCert.Certificate[0]})),
				TLSClientPrivateKeyPEM:  cliKeyPEM,
			},
		},
		Delivery: toMap(t, delivery),
	}
	if err := manager.ApplySite(site); err != nil {
		t.Fatalf("apply pools site: %v", err)
	}

	// Default path -> default origin
	if r := requestEdgeRaw(t, port, "pools.example.test", http.MethodGet, "/home", nil, nil); r.status != 200 || string(r.body) != "default" {
		t.Fatalf("/home got status=%d body=%q", r.status, r.body)
	}
	// /api/* without cookie -> api-main pool
	if r := requestEdgeRaw(t, port, "pools.example.test", http.MethodGet, "/api/users", nil, nil); r.status != 200 || string(r.body) != "api-v1" {
		t.Fatalf("/api/users got status=%d body=%q", r.status, r.body)
	}
	// /api/* with release=beta cookie -> api-beta HTTPS mTLS pool
	if r := requestEdgeRaw(t, port, "pools.example.test", http.MethodGet, "/api/users", http.Header{"Cookie": {"release=beta"}}, nil); r.status != 200 || string(r.body) != "api-beta-https" {
		t.Fatalf("/api/users beta cookie got status=%d body=%q", r.status, r.body)
	}
	// Non-/api path with release=beta cookie must NOT match api-beta split (pool path constraint preserved)
	if r := requestEdgeRaw(t, port, "pools.example.test", http.MethodGet, "/home", http.Header{"Cookie": {"release=beta"}}, nil); r.status != 200 || string(r.body) != "default" {
		t.Fatalf("/home beta cookie leaked to api-beta: status=%d body=%q", r.status, r.body)
	}
}

func TestDeliverySharedSplitPoolFallsBackToDefaultOrigin(t *testing.T) {
	origin := func(name string) *httptest.Server {
		server := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) }))
		t.Cleanup(server.Close)
		return server
	}
	base, canary := origin("A"), origin("B")
	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)
	delivery := policy.DefaultDeliveryPolicy()
	delivery.OriginPools = []policy.PathOriginPool{{
		Name: "pool-canary", Paths: []string{"/canary/*"},
		Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: canary.Listener.Addr().String()}},
	}}
	delivery.Splits = []policy.TrafficSplitRule{
		{Name: "header", Pool: "pool-canary", HeaderName: "X-Canary", Value: "true"},
		{Name: "cookie", Pool: "pool-canary", CookieName: "release", Value: "beta"},
	}
	const host = "canary.example.test"
	site := SiteConfig{SiteID: "canary", Version: 1, Domains: []string{host},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: base.Listener.Addr().String()}},
		Delivery: toMap(t, delivery)}
	if err := manager.ApplySite(site); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path    string
		headers http.Header
		want    string
	}{
		{"/canary/item", http.Header{"X-Canary": {"true"}}, "B"},
		{"/canary/item", http.Header{"Cookie": {"release=beta"}}, "B"},
		{"/canary/item", nil, "A"},
		{"/canary/item", http.Header{"X-Canary": {"false"}}, "A"},
		{"/other", http.Header{"X-Canary": {"true"}}, "A"},
	} {
		got := requestEdgeRaw(t, port, host, http.MethodGet, tc.path, tc.headers, nil)
		if got.status != http.StatusOK || string(got.body) != tc.want {
			t.Errorf("%s headers=%v: status=%d origin=%q, want %q", tc.path, tc.headers, got.status, got.body, tc.want)
		}
	}
}

func TestBehaviorOriginClientHeaders(t *testing.T) {
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(r.Header)
	}))
	defer origin.Close()
	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)
	address := strings.TrimPrefix(origin.URL, "http://")
	const host = "client-ip.example.test"
	site := SiteConfig{SiteID: "client-ip", Version: 1, Domains: []string{host}, Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port}, Origins: []OriginConfig{{Protocol: "http", Address: address}}}
	alternate := []string{"Forwarded", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "Client-IP", "Fastly-Client-IP", "X-Original-Forwarded-For", "X_Real_IP", "X_Forwarded_For"}
	check := func(path, want string, chain ...string) {
		t.Helper()
		hdr := http.Header{"X-Forwarded-For": chain, "X-Real-IP": {"192.0.2.1", "192.0.2.2"}, "X-Forwarded-Proto": {"https"}, "X-Forwarded-Host": {"invalid.example"}, "X-Example": {"preserved"}}
		for _, key := range alternate {
			hdr.Set(key, "192.0.2.1")
		}
		got := requestEdgeRaw(t, port, host, http.MethodGet, path, hdr, nil)
		var headers http.Header
		if got.status != 200 || json.Unmarshal(got.body, &headers) != nil {
			t.Fatalf("status=%d body=%s", got.status, got.body)
		}
		for key, value := range map[string]string{"X-Forwarded-For": want, "X-Real-IP": want, "X-Forwarded-Proto": "http", "X-Forwarded-Host": host, "X-Example": "preserved"} {
			if len(headers.Values(key)) != 1 || headers.Get(key) != value {
				t.Errorf("%s=%q, want %q", key, headers.Values(key), value)
			}
		}
		for _, key := range alternate {
			if headers.Values(key) != nil {
				t.Errorf("unexpected %s=%q", key, headers.Values(key))
			}
		}
	}
	if err := manager.ApplySite(site); err != nil {
		t.Fatal(err)
	}
	check("/direct", "127.0.0.1", "192.0.2.1")
	waf := policy.WAFPolicy{Enabled: true, TrustedProxyChain: true, TrustedProxies: []string{"10.0.0.0/8"}}
	site.Version++
	site.WAF = toMap(t, waf)
	if err := manager.ApplySite(site); err != nil {
		t.Fatal(err)
	}
	check("/untrusted", "127.0.0.1", "198.51.100.10, 10.1.1.1")
	waf.TrustedProxies = append(waf.TrustedProxies, "127.0.0.1/32")
	site.Version++
	site.WAF = toMap(t, waf)
	delivery := policy.DefaultDeliveryPolicy()
	delivery.OriginPools = []policy.PathOriginPool{{Name: "alternate", Paths: []string{"/pool/*"}, Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: address}}}}
	delivery.RequestHeaders = []policy.HeaderRule{
		{Operation: "ADD", Name: "X-Forwarded-For", Value: "192.0.2.3"},
		{Operation: "SET", Name: "X-Real-IP", Value: "192.0.2.4"},
	}
	cache := policy.DefaultCachePolicy()
	cache.Rules = []policy.CacheRule{{
		Name: "static", TTL: policy.CacheTTL{DefaultSeconds: 60},
		Conditions: policy.CacheConditions{GroupOperator: "AND", Groups: []policy.CacheConditionGroup{
			{Operator: "AND", Rules: []policy.CacheConditionRule{{Type: "PATH_PREFIX", Values: []string{"/static/"}}}},
		}},
	}}
	site.Cache = toMap(t, cache)
	site.Delivery = toMap(t, delivery)
	if err := manager.ApplySite(site); err != nil {
		t.Fatal(err)
	}
	check("/trusted", "198.51.100.10", "192.0.2.1, 198.51.100.10", "10.1.1.1, 10.1.1.2")
	check("/static/miss.js", "198.51.100.12", "198.51.100.12, 10.1.1.1")
	check("/pool/ipv6", "2001:db8::1", "[2001:db8::1]:443, 10.1.1.1")
	check("/invalid", "127.0.0.1", "198.51.100.10, invalid, 10.1.1.1")
	check("/missing", "127.0.0.1")
	waf.Enabled = false
	site.Version++
	site.WAF = toMap(t, waf)
	if err := manager.ApplySite(site); err != nil {
		t.Fatal(err)
	}
	check("/disabled-rules", "198.51.100.11", "198.51.100.11")
}
