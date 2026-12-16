package edgeagent

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"goveto-edge/caddy/agentlog"
	"goveto-edge/caddy/origingovernance"
	cachefs "goveto-edge/caddy/simplefs"
	"goveto-edge/internal/buildinfo"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/testorigin"
)

func TestBehaviorObservabilityAccessLogPrivacyMetricsAndCLI(t *testing.T) {
	t.Run("live_caddy_access_log_privacy_and_upstream_metadata", func(t *testing.T) {
		root := t.TempDir()
		queue, err := OpenLogQueue(filepath.Join(root, "logs.db"), 16<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer queue.Close()

		policy := logPolicyFromEnv()
		cfg := AccessLogConfig{
			BufferBytes:   4 << 20,
			BufferRecords: 1024,
			BatchBytes:    1 << 20,
			BatchRecords:  10,
			FlushInterval: 20 * time.Millisecond,
		}
		if err := queue.StartAccessPipeline(policy, cfg); err != nil {
			t.Fatal(err)
		}
		agentlog.SetSink(agentLogSink{queue: queue})
		t.Cleanup(func() { agentlog.SetSink(nil) })

		origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Set-Cookie", "session=top-secret-cookie")
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "created")
		}))
		defer origin.Close()

		port := freePort(t)
		cacheDir := filepath.Join(root, "cache")
		t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDir, 1<<40, 0))
		manager := newE2EConfigManager(filepath.Join(root, "sites.json"), ":"+strconv.Itoa(port))
		manager.nodeConfig = NodeConfig{CacheDirectory: cacheDir, MaxSizeBytes: 32 << 20, MaxDiskUsagePercent: 90}
		t.Cleanup(func() { _ = manager.Stop() })

		deadPort := freePort(t)
		site := SiteConfig{
			SiteID:   "site-obs-ok",
			Version:  7,
			Domains:  []string{"obs.example.test"},
			Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		}
		if err := manager.ApplySite(site); err != nil {
			t.Fatal(err)
		}
		deadSite := SiteConfig{
			SiteID:   "site-obs-err",
			Version:  3,
			Domains:  []string{"obs-err.example.test"},
			Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:  []OriginConfig{{Protocol: "http", Address: "127.0.0.1:" + strconv.Itoa(deadPort)}},
			OriginPolicy: edgeprotocol.OriginPolicyConfig{
				TimeoutMS: 1000,
				Retry:     edgeprotocol.OriginRetryConfig{Retries: 0},
			},
		}
		if err := manager.ApplySite(deadSite); err != nil {
			t.Fatal(err)
		}

		// 1. Successful request with sensitive query & headers
		okResp := requestEdgeRaw(t, port, "obs.example.test", http.MethodGet, "/account?password=leaked&token=123", http.Header{
			"Authorization": {"Bearer super-secret-jwt"},
			"Cookie":        {"auth=secret-cookie"},
			"X-Api-Key":     {"secret-api-key"},
		}, nil)
		if okResp.status != http.StatusCreated {
			t.Fatalf("status=%d want 201", okResp.status)
		}

		// 2. Failing origin request -> 502 with handler_error logged
		errResp := requestEdgeRaw(t, port, "obs-err.example.test", http.MethodGet, "/broken?secret=xyz", nil, nil)
		if errResp.status != http.StatusBadGateway {
			t.Fatalf("dead site status=%d want 502", errResp.status)
		}

		var records []LogRecord
		waitUntil(t, 5*time.Second, "access logs flushed to bbolt", func() bool {
			batch, err := queue.Batch(100)
			if err != nil {
				return false
			}
			var gotOK, gotErr bool
			for _, rec := range batch {
				if rec.Type == "access" && rec.SiteID == "site-obs-ok" {
					gotOK = true
				}
				if rec.Type == "access" && rec.SiteID == "site-obs-err" {
					gotErr = true
				}
			}
			if gotOK && gotErr {
				records = batch
				return true
			}
			return false
		})

		var checkedOK, checkedErr bool
		for _, rec := range records {
			if rec.Type != "access" {
				continue
			}
			raw := string(rec.Payload)
			if strings.Contains(raw, "leaked") || strings.Contains(raw, "super-secret-jwt") ||
				strings.Contains(raw, "secret-cookie") || strings.Contains(raw, "secret-api-key") ||
				strings.Contains(raw, "top-secret-cookie") {
				t.Fatalf("privacy violation in persisted access log: %s", raw)
			}
			var entry map[string]any
			if err := json.Unmarshal(rec.Payload, &entry); err != nil {
				t.Fatalf("invalid JSON access log: %v", err)
			}
			reqObj, _ := entry["request"].(map[string]any)
			switch rec.SiteID {
			case "site-obs-ok":
				checkedOK = true
				if rec.ConfigVersion != 7 {
					t.Fatalf("site-obs-ok config_version=%d want 7", rec.ConfigVersion)
				}
				if uri, _ := reqObj["uri"].(string); uri != "/account" {
					t.Fatalf("query was not stripped: uri=%q", uri)
				}
				if ip, _ := reqObj["remote_ip"].(string); ip != "127.0.0.0" {
					t.Fatalf("IPv4 was not /24 masked: remote_ip=%q", ip)
				}
				if entry["upstream_address"] == "" || entry["upstream_status"] != float64(http.StatusCreated) {
					t.Fatalf("missing upstream metadata: addr=%v status=%v (%T)", entry["upstream_address"], entry["upstream_status"], entry["upstream_status"])
				}
			case "site-obs-err":
				checkedErr = true
				if rec.ConfigVersion != 3 {
					t.Fatalf("site-obs-err config_version=%d want 3", rec.ConfigVersion)
				}
				if he, _ := entry["handler_error"].(string); he == "" {
					t.Fatalf("expected handler_error on 502 access log, got %v", entry)
				}
			}
		}
		if !checkedOK || !checkedErr {
			t.Fatalf("missing expected access records: ok=%t err=%t", checkedOK, checkedErr)
		}
	})

	t.Run("benchmark_metrics_endpoints_and_cli_commands", func(t *testing.T) {
		root := t.TempDir()
		queue, err := OpenLogQueue(filepath.Join(root, "logs.db"), 8<<20)
		if err != nil {
			t.Fatal(err)
		}
		defer queue.Close()
		store := NewNodeConfigStore(filepath.Join(root, "node.json"))
		if err := store.Set(NodeConfig{CacheDirectory: filepath.Join(root, "cache"), AutoMaxSize: true, MaxDiskUsagePercent: 80}); err != nil {
			t.Fatal(err)
		}

		srv := testorigin.NewServer(t, benchmarkMetricsHandler(queue, store))
		defer srv.Close()

		// GET /metrics
		res, err := http.Get(srv.URL + "/metrics")
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("GET /metrics err=%v status=%v", err, res)
		}
		var metrics map[string]any
		_ = json.NewDecoder(res.Body).Decode(&metrics)
		res.Body.Close()
		if _, ok := metrics["heap_bytes"]; !ok {
			t.Fatalf("metrics missing heap_bytes: %v", metrics)
		}

		// POST /variant?value=control -> GET /variant -> POST /variant?value=full
		postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/variant?value=control", nil)
		postResp, err := http.DefaultClient.Do(postReq)
		if err != nil || postResp.StatusCode != http.StatusNoContent {
			t.Fatalf("POST /variant control failed: %v", err)
		}
		postResp.Body.Close()
		t.Cleanup(func() {
			queue.setBenchmarkAccessLogsEnabled(true)
			agentlog.SetBenchmarkAccessLogsEnabled(true)
			origingovernance.SetBenchmarkObservabilityEnabled(true)
		})

		getVar, err := http.Get(srv.URL + "/variant")
		if err != nil {
			t.Fatal(err)
		}
		var vResp map[string]string
		_ = json.NewDecoder(getVar.Body).Decode(&vResp)
		getVar.Body.Close()
		if vResp["variant"] != "control" {
			t.Fatalf("variant=%q want control", vResp["variant"])
		}

		// CLI: version & hardware benchmark
		var verOut bytes.Buffer
		if !buildinfo.PrintCommand([]string{"version"}, &verOut, "edge-agent") || !strings.Contains(verOut.String(), "edge-agent") {
			t.Fatalf("version CLI output unexpected: %q", verOut.String())
		}
		var benchOut bytes.Buffer
		handled, err := RunHardwareBenchmarkCommand([]string{"benchmark", "-directory", filepath.Join(root, "bench"), "-bytes", "1048576"}, &benchOut)
		if !handled || err != nil {
			t.Fatalf("benchmark CLI failed: handled=%t err=%v", handled, err)
		}
		var hw HardwareProfile
		if err := json.Unmarshal(benchOut.Bytes(), &hw); err != nil {
			t.Fatalf("decode hardware profile: %v", err)
		}
		if hw.Architecture == "" || hw.CacheDiskWriteBytesPerSecond == nil || *hw.CacheDiskWriteBytesPerSecond == 0 {
			t.Fatalf("unexpected hardware profile: %+v", hw)
		}
	})
}
