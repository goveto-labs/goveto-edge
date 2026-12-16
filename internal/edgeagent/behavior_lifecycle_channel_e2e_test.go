package edgeagent

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	cachefs "goveto-edge/caddy/simplefs"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/geoipdb"
	"goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

type mockGatewayConn struct {
	stream     edgeprotocol.ManagementConnectServer
	peerSerial *big.Int
	sendCh     chan *edgeprotocol.ServerMessage
}

type mockBehaviorGateway struct {
	mu           sync.Mutex
	ca           *x509.Certificate
	caKey        ed25519.PrivateKey
	geoIPBytes   []byte
	geoIPSHA256  string
	geoIPChunkSz int

	hellos        []*edgeprotocol.AgentHello
	heartbeats    []*edgeprotocol.AgentHeartbeat
	taskResults   map[string]edgeprotocol.AgentTaskResult
	logBatches    []*edgeprotocol.AgentLogBatch
	credRequests  []*edgeprotocol.CredentialRequest
	peerSerials   []int64
	activeConn    *mockGatewayConn
	connCount     int
	rejectLogsCnt atomic.Int32
	nextCertSer   atomic.Int64
}

func newMockBehaviorGateway(ca *x509.Certificate, caKey ed25519.PrivateKey, geoIPBytes []byte, geoIPSHA string) *mockBehaviorGateway {
	gw := &mockBehaviorGateway{
		ca:           ca,
		caKey:        caKey,
		geoIPBytes:   geoIPBytes,
		geoIPSHA256:  geoIPSHA,
		geoIPChunkSz: 4096,
		taskResults:  map[string]edgeprotocol.AgentTaskResult{},
	}
	gw.rejectLogsCnt.Store(1) // Reject first log batch once to verify backoff & retry
	gw.nextCertSer.Store(2002)
	return gw
}

func (g *mockBehaviorGateway) Connect(stream edgeprotocol.ManagementConnectServer) error {
	var serial *big.Int
	if p, ok := peer.FromContext(stream.Context()); ok {
		if info, ok := p.AuthInfo.(credentials.TLSInfo); ok && len(info.State.PeerCertificates) > 0 {
			serial = info.State.PeerCertificates[0].SerialNumber
		}
	}
	conn := &mockGatewayConn{
		stream:     stream,
		peerSerial: serial,
		sendCh:     make(chan *edgeprotocol.ServerMessage, 32),
	}
	g.mu.Lock()
	g.activeConn = conn
	g.connCount++
	if serial != nil {
		g.peerSerials = append(g.peerSerials, serial.Int64())
	}
	g.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stream.Context().Done():
				errCh <- stream.Context().Err()
				return
			case msg := <-conn.sendCh:
				if err := stream.Send(msg); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		switch {
		case msg.Hello != nil:
			g.mu.Lock()
			g.hellos = append(g.hellos, msg.Hello)
			g.mu.Unlock()
			conn.sendCh <- &edgeprotocol.ServerMessage{
				Welcome: &edgeprotocol.ServerWelcome{
					HeartbeatSeconds:   2,
					MaxInflightTasks:   4,
					RotateBeforeHours:  24,
					MaxLogBatchRecords: 50,
					MaxLogBatchBytes:   1 << 20,
				},
			}
		case msg.Heartbeat != nil:
			g.mu.Lock()
			g.heartbeats = append(g.heartbeats, msg.Heartbeat)
			g.mu.Unlock()
		case msg.TaskResult != nil:
			g.mu.Lock()
			g.taskResults[msg.TaskResult.TaskID] = *msg.TaskResult
			g.mu.Unlock()
		case msg.Logs != nil:
			g.mu.Lock()
			g.logBatches = append(g.logBatches, msg.Logs)
			g.mu.Unlock()
			if g.rejectLogsCnt.Add(-1) >= 0 {
				conn.sendCh <- &edgeprotocol.ServerMessage{
					LogsAck: &edgeprotocol.AgentLogAck{
						Accepted:     false,
						RetryAfterMS: 50,
						Error:        "simulated backpressure",
					},
				}
			} else {
				conn.sendCh <- &edgeprotocol.ServerMessage{
					LogsAck: &edgeprotocol.AgentLogAck{
						Accepted: true,
						Through:  msg.Logs.Through,
					},
				}
			}
		case msg.CredentialRequest != nil:
			g.mu.Lock()
			g.credRequests = append(g.credRequests, msg.CredentialRequest)
			g.mu.Unlock()
		}
		select {
		case sendErr := <-errCh:
			return sendErr
		default:
		}
	}
}

func (g *mockBehaviorGateway) DownloadGeoIP(req *edgeprotocol.GeoIPDownloadRequest, stream edgeprotocol.ManagementDownloadGeoIPServer) error {
	if req.NodeID == "" || req.SHA256 != g.geoIPSHA256 {
		return fmt.Errorf("unexpected GeoIP download request: %+v", req)
	}
	for offset := 0; offset < len(g.geoIPBytes); offset += g.geoIPChunkSz {
		end := min(offset+g.geoIPChunkSz, len(g.geoIPBytes))
		if err := stream.Send(&edgeprotocol.GeoIPChunk{
			Offset: int64(offset),
			Data:   g.geoIPBytes[offset:end],
		}); err != nil {
			return err
		}
	}
	return nil
}

func (g *mockBehaviorGateway) send(msg *edgeprotocol.ServerMessage) {
	g.mu.Lock()
	conn := g.activeConn
	g.mu.Unlock()
	if conn != nil {
		conn.sendCh <- msg
	}
}

func (g *mockBehaviorGateway) dispatchTask(t *testing.T, id, kind string, payload any) edgeprotocol.AgentTaskResult {
	t.Helper()
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		raw = b
	}
	g.send(&edgeprotocol.ServerMessage{
		Task: &edgeprotocol.AgentTask{ID: id, Kind: kind, Payload: raw},
	})
	var res edgeprotocol.AgentTaskResult
	waitUntil(t, 10*time.Second, "task result "+id, func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		var ok bool
		res, ok = g.taskResults[id]
		return ok
	})
	return res
}

func TestBehaviorLifecycleChannelEndToEnd(t *testing.T) {
	geoPath := filepath.Join("..", "testdata", "GeoIP2-City-Test.mmdb")
	geoMeta, _, err := geoipdb.Inspect(geoPath)
	if err != nil {
		t.Fatalf("inspect test GeoIP db: %v", err)
	}
	geoBytes, err := os.ReadFile(geoPath)
	if err != nil {
		t.Fatalf("read test GeoIP db: %v", err)
	}

	caCert, caKey, caPEM := createTestCertificateAuthority(t)
	serverCert, _ := createSignedCertificate(t, caCert, caKey, "gateway.edge.test", true)
	nodeID := "550e8400-e29b-41d4-a716-446655440101"
	clientCert, clientKeyPEM := createSignedCertificate(t, caCert, caKey, nodeID, false)
	clientCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientCert.Certificate[0]}))
	parsedInitial, err := x509.ParseCertificate(clientCert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	initialSerial := parsedInitial.SerialNumber.Int64()

	clientCAPool := x509.NewCertPool()
	clientCAPool.AddCert(caCert)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lis.Close()

	gw := newMockBehaviorGateway(caCert, caKey, geoBytes, geoMeta.SHA256)
	grpcServer := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientCAPool,
			NextProtos:   []string{"h2"},
		})),
		grpc.ForceServerCodec(edgeprotocol.JSONCodec{}),
	)
	edgeprotocol.RegisterManagementServer(grpcServer, gw)
	go func() { _ = grpcServer.Serve(lis) }()
	defer grpcServer.Stop()

	var originHits atomic.Int32
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := originHits.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Set-Cookie", "sid=supersecret")
		w.Header().Set("Surrogate-Key", "tag-alpha")
		// Drop Set-Cookie for /cacheable so it caches cleanly; keep it for /private-log
		if r.URL.Path == "/cacheable" {
			w.Header().Del("Set-Cookie")
		}
		_, _ = fmt.Fprintf(w, "origin-hit-%d", n)
	}))
	defer origin.Close()

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cacheDir := filepath.Join(root, "cache")
	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDir, 1<<40, 0))
	identityPath := filepath.Join(root, "identity.json")
	if err := WriteIdentity(identityPath, Identity{
		NodeID:         nodeID,
		GatewayAddress: lis.Addr().String(),
		ServerName:     "gateway.edge.test",
		CACertificate:  caPEM,
		Certificate:    clientCertPEM,
		PrivateKey:     clientKeyPEM,
	}); err != nil {
		t.Fatal(err)
	}

	httpPort := freePort(t)
	if redisURL := testRedisURL(); redisURL != "" {
		t.Setenv("EDGE_AGENT_REDIS_URL", redisURL)
	}
	t.Setenv("EDGE_AGENT_DATA_DIR", dataDir)
	t.Setenv("EDGE_AGENT_IDENTITY_FILE", identityPath)
	t.Setenv("EDGE_USER_LISTEN", "127.0.0.1:"+strconv.Itoa(httpPort))
	t.Setenv("EDGE_AGENT_LOG_FLUSH_INTERVAL", "20ms")

	ctx, cancel := context.WithCancel(context.Background())
	agent := New()
	runDone := make(chan error, 1)
	go func() { runDone <- agent.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
		}
	}()

	// 1. Wait for initial mTLS handshake & AgentHello.
	waitUntil(t, 10*time.Second, "initial AgentHello", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.hellos) >= 1
	})
	gw.mu.Lock()
	hello1 := gw.hellos[0]
	gw.mu.Unlock()
	if hello1.NodeID != nodeID || hello1.AgentVersion == "" || hello1.Redis == nil {
		t.Fatalf("unexpected AgentHello: %+v", hello1)
	}
	if redisURL := testRedisURL(); redisURL != "" && !hello1.Redis.Available {
		t.Fatalf("expected Redis available when %q is set, got err=%q", redisURL, hello1.Redis.Error)
	}

	// 2. Task: NODE_CACHE_CONFIG with visible debug keys to exercise access log redaction.
	nodeCfgRes := gw.dispatchTask(t, "task-node-cache", edgeprotocol.TaskNodeCacheConfig, NodeConfig{
		CacheDirectory:      cacheDir,
		AutoMaxSize:         false,
		MaxSizeBytes:        64 << 20,
		MaxDiskUsagePercent: 85,
		DebugMode:           true,
	})
	if !nodeCfgRes.Success {
		t.Fatalf("NODE_CACHE_CONFIG failed: %s", nodeCfgRes.Error)
	}

	// 3. Task: SYNC_GEOIP_DATABASE via gRPC DownloadGeoIP stream.
	geoRes := gw.dispatchTask(t, "task-sync-geoip", edgeprotocol.TaskSyncGeoIP, edgeprotocol.GeoIPSyncPayload{
		SHA256:     geoMeta.SHA256,
		Size:       geoMeta.Size,
		BuildEpoch: geoMeta.BuildEpoch,
	})
	if !geoRes.Success {
		t.Fatalf("SYNC_GEOIP_DATABASE failed: %s", geoRes.Error)
	}

	// 4. Task: APPLY_SITE_CONFIG (cache + GeoIP WAF rule).
	wafPolicy := policy.WAFPolicy{
		Enabled:           true,
		TrustedProxyChain: true,
		TrustedProxies:    []string{"127.0.0.1/32"},
		RuleSets: []policy.WAFRuleSet{{
			ID: "geo-set", Name: "Geo", Enabled: true,
			Rules: []policy.WAFRule{{
				ID: "geo-gb", Name: "Block GB", Enabled: true, Type: policy.WAFRuleTypeMatch,
				Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
					Operator: "AND", Conditions: []policy.WAFCondition{
						{Field: "COUNTRY", Operator: "EQUALS", Value: "GB"},
					},
				}}},
				Action: policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusForbidden},
			}},
		}},
	}
	siteCfg := SiteConfig{
		SiteID:   "site-channel-e2e",
		Version:  1,
		Domains:  []string{"channel.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: httpPort},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		Cache:    toMap(t, cachePolicyWithCatchAllRule()),
		WAF:      toMap(t, wafPolicy),
	}
	applyRes := gw.dispatchTask(t, "task-apply-v1", edgeprotocol.TaskApplySiteConfig, siteCfg)
	if !applyRes.Success {
		t.Fatalf("APPLY_SITE_CONFIG failed: %s", applyRes.Error)
	}

	// 5. Real data-plane requests: Cache MISS -> HIT, GeoIP WAF block, sensitive access log generation.
	r1 := requestEdgeRaw(t, httpPort, "channel.example.test", http.MethodGet, "/cacheable?token=supersecret", http.Header{
		"X-Forwarded-For": {"1.2.3.4"},
		"X-Api-Key":       {"api-secret-key"},
	}, nil)
	if r1.status != http.StatusOK || r1.header.Get("X-Cache") != "MISS" || string(r1.body) != "origin-hit-1" {
		t.Fatalf("r1 unexpected: status=%d cache=%q body=%q", r1.status, r1.header.Get("X-Cache"), r1.body)
	}
	r2 := requestEdgeRaw(t, httpPort, "channel.example.test", http.MethodGet, "/cacheable?token=supersecret", http.Header{
		"X-Forwarded-For": {"1.2.3.4"},
	}, nil)
	if r2.status != http.StatusOK || r2.header.Get("X-Cache") != "HIT" || string(r2.body) != "origin-hit-1" {
		t.Fatalf("r2 unexpected: status=%d cache=%q body=%q", r2.status, r2.header.Get("X-Cache"), r2.body)
	}
	for _, header := range []http.Header{r1.header, r2.header} {
		if !strings.Contains(header.Get("Cache-Status"), "token=supersecret") {
			t.Fatal("expected debug cache key on both MISS and HIT")
		}
	}
	rGeo := requestEdgeRaw(t, httpPort, "channel.example.test", http.MethodGet, "/cacheable", http.Header{
		"X-Forwarded-For": {"81.2.69.160"},
	}, nil)
	if rGeo.status != http.StatusForbidden || rGeo.header.Get("X-Goveto-WAF-Rule") != "geo-gb" {
		t.Fatalf("GeoIP WAF rule did not block GB: status=%d headers=%v", rGeo.status, rGeo.header)
	}

	// 6. Task: PURGE_SITE (TAG purge via Surrogate-Key) -> next request must MISS.
	purgeRes := gw.dispatchTask(t, "task-purge-tag", edgeprotocol.TaskPurgeSite, edgeprotocol.PurgeRequest{
		SiteID: "site-channel-e2e",
		Type:   "TAG",
		Values: []string{"tag-alpha"},
	})
	if !purgeRes.Success {
		t.Fatalf("PURGE_SITE failed: %s", purgeRes.Error)
	}
	var parsedPurge edgeprotocol.PurgeResult
	if err := json.Unmarshal(purgeRes.Result, &parsedPurge); err != nil || parsedPurge.Objects < 1 {
		t.Fatalf("unexpected purge result: %s err=%v", purgeRes.Result, err)
	}
	r3 := requestEdgeRaw(t, httpPort, "channel.example.test", http.MethodGet, "/cacheable?token=supersecret", http.Header{
		"X-Forwarded-For": {"1.2.3.4"},
	}, nil)
	if r3.status != http.StatusOK || r3.header.Get("X-Cache") != "MISS" || string(r3.body) != "origin-hit-2" {
		t.Fatalf("r3 after purge unexpected: status=%d cache=%q body=%q", r3.status, r3.header.Get("X-Cache"), r3.body)
	}

	// 7. Task: Unsupported kind returns structured failure.
	badRes := gw.dispatchTask(t, "task-unknown", "DOES_NOT_EXIST", map[string]any{})
	if badRes.Success || !strings.Contains(badRes.Error, "unsupported agent task kind") {
		t.Fatalf("expected unsupported task kind error, got %+v", badRes)
	}

	// 8. Verify access logs uploaded over gRPC, retried after initial reject, redacted, and drained on Ack.
	waitUntil(t, 10*time.Second, "retried and acked access log batch", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		if len(gw.logBatches) < 2 {
			return false
		}
		var miss, hit bool
		for _, batch := range gw.logBatches {
			for _, rec := range batch.Records {
				if rec.Type != "access" || rec.SiteID != "site-channel-e2e" || rec.ConfigVersion != 1 {
					continue
				}
				raw := string(rec.Payload)
				if strings.Contains(raw, "supersecret") || strings.Contains(raw, "api-secret-key") {
					t.Fatalf("unredacted secret in uploaded access log %d", rec.ID)
				}
				var event struct {
					Request struct {
						URI string `json:"uri"`
					} `json:"request"`
					Response http.Header `json:"resp_headers"`
				}
				if err := json.Unmarshal(rec.Payload, &event); err != nil {
					t.Fatal(err)
				}
				if event.Request.URI != "/cacheable" {
					continue
				}
				switch event.Response.Get("X-Cache") {
				case "MISS":
					miss = true
				case "HIT":
					hit = true
				default:
					continue
				}
				if event.Response.Get("Cache-Status") != "[REDACTED]" {
					t.Fatalf("Cache-Status was not redacted for log %d", rec.ID)
				}
			}
		}
		return miss && hit
	})

	// Two beats should arrive well before the old ten-second interval.
	waitUntil(t, 7*time.Second, "two heartbeats at the negotiated interval", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.heartbeats) >= 2
	})

	// 9. Credential rotation over live mTLS gRPC stream -> persist -> reconnect with new cert.
	gw.send(&edgeprotocol.ServerMessage{RotateCredential: true})
	waitUntil(t, 10*time.Second, "CredentialRequest", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.credRequests) >= 1
	})
	gw.mu.Lock()
	csrPEM := gw.credRequests[0].CSRPEM
	gw.mu.Unlock()

	// Verify PendingCSR & PendingKey were persisted before receiving new cert.
	pendingID, err := LoadIdentity(identityPath)
	if err != nil || pendingID.PendingCSR == "" || pendingID.PendingKey == "" {
		t.Fatalf("expected PendingCSR/PendingKey persisted during rotation: err=%v id=%+v", err, pendingID)
	}

	rotatedSerial := gw.nextCertSer.Load()
	rotatedCertPEM := signCSRWithCA(t, caCert, caKey, csrPEM, rotatedSerial)
	gw.send(&edgeprotocol.ServerMessage{
		Credential: &edgeprotocol.CredentialUpdate{
			CertificatePEM: rotatedCertPEM,
			NotAfter:       time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		},
	})

	waitUntil(t, 10*time.Second, "reconnect with rotated mTLS certificate", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.hellos) >= 2 && len(gw.peerSerials) >= 2
	})
	gw.mu.Lock()
	secondSerial := gw.peerSerials[len(gw.peerSerials)-1]
	hello2 := gw.hellos[len(gw.hellos)-1]
	gw.mu.Unlock()
	if secondSerial == initialSerial || secondSerial != rotatedSerial {
		t.Fatalf("expected rotated peer cert serial=%d (initial=%d), got %d", rotatedSerial, initialSerial, secondSerial)
	}
	if hello2.SiteVersions["site-channel-e2e"] != 1 || hello2.GeoIP.SHA256 != geoMeta.SHA256 {
		t.Fatalf("second hello did not preserve state: %+v", hello2)
	}
	rotatedID, err := LoadIdentity(identityPath)
	if err != nil || rotatedID.PendingCSR != "" || rotatedID.PendingKey != "" {
		t.Fatalf("expected PendingCSR/PendingKey cleared after rotation: err=%v", err)
	}

	// 10. Graceful stop & restart -> Restore() serves persisted site immediately -> Disabled tombstone removes it.
	cancel()
	select {
	case <-runDone:
	case <-time.After(10 * time.Second):
		t.Fatal("first agent did not stop cleanly")
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	agent2 := New()
	runDone2 := make(chan error, 1)
	go func() { runDone2 <- agent2.Run(ctx2) }()
	defer func() {
		cancel2()
		select {
		case <-runDone2:
		case <-time.After(5 * time.Second):
		}
	}()

	waitUntil(t, 10*time.Second, "third AgentHello after restart", func() bool {
		gw.mu.Lock()
		defer gw.mu.Unlock()
		return len(gw.hellos) >= 3
	})
	restored := requestEdgeRaw(t, httpPort, "channel.example.test", http.MethodGet, "/cacheable?token=supersecret", http.Header{
		"X-Forwarded-For": {"1.2.3.4"},
	}, nil)
	if restored.status != http.StatusOK {
		t.Fatalf("restored site failed to serve: status=%d body=%q", restored.status, restored.body)
	}

	// Disable site (tombstone version 2) -> site returns 404.
	disableRes := gw.dispatchTask(t, "task-disable-v2", edgeprotocol.TaskApplySiteConfig, SiteConfig{
		SiteID:   "site-channel-e2e",
		Version:  2,
		Disabled: true,
	})
	if !disableRes.Success {
		t.Fatalf("disable site failed: %s", disableRes.Error)
	}
	// Note: when all sites are disabled, Caddy has no active HTTP servers bound on httpPort,
	// or if another site exists it returns 404. Verify SiteVersions omits the disabled tombstone.
	if versions := agent2.configs.SiteVersions(); len(versions) != 0 {
		t.Fatalf("expected empty SiteVersions after disabling sole site, got %v", versions)
	}
}
