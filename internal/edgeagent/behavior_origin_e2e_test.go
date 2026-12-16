package edgeagent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	origingovernance "goveto-edge/caddy/origingovernance"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/testorigin"
)

func TestBehaviorOriginSchedulersPriorityHeadersAndMetrics(t *testing.T) {
	origingovernance.ResetMetrics()
	t.Cleanup(origingovernance.ResetMetrics)

	var aCount, bCount, cCount atomic.Int32
	var aFail atomic.Bool
	var aSlowGate chan struct{}
	var gateMu sync.Mutex

	makeOrigin := func(name string, counter *atomic.Int32, controllable bool) *httptest.Server {
		return testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			if controllable {
				if aFail.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				gateMu.Lock()
				gate := aSlowGate
				gateMu.Unlock()
				if gate != nil {
					<-gate
				}
			}
			w.Header().Set("X-Seen-Host", r.Host)
			w.Header().Set("X-Seen-Token", r.Header.Get("X-Origin-Token"))
			_, _ = io.WriteString(w, name)
		}))
	}

	originA := makeOrigin("A", &aCount, true)
	defer originA.Close()
	originB := makeOrigin("B", &bCount, false)
	defer originB.Close()
	originC := makeOrigin("C", &cCount, false)
	defer originC.Close()

	addrA := strings.TrimPrefix(originA.URL, "http://")
	addrB := strings.TrimPrefix(originB.URL, "http://")
	addrC := strings.TrimPrefix(originC.URL, "http://")

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)
	var version uint64

	apply := func(scheduler string, origins []OriginConfig, policy edgeprotocol.OriginPolicyConfig) {
		t.Helper()
		version++
		site := SiteConfig{
			SiteID:       "site-origin-sched",
			Version:      version,
			Domains:      []string{"origin-sched.example.test"},
			Listener:     ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:      origins,
			Scheduler:    scheduler,
			OriginPolicy: policy,
		}
		if err := manager.ApplySite(site); err != nil {
			t.Fatalf("apply scheduler %q v%d: %v", scheduler, version, err)
		}
	}

	basePolicy := edgeprotocol.OriginPolicyConfig{
		TimeoutMS: 3000,
		Headers:   map[string][]string{"X-Origin-Token": {"edge-secret-42"}},
		Transport: edgeprotocol.OriginTransportConfig{IPVersion: "ipv4"},
		PassiveHealth: edgeprotocol.OriginPassiveHealthConfig{
			Enabled: false,
		},
	}

	t.Run("round_robin_headers_host_and_ipv4", func(t *testing.T) {
		apply("round_robin", []OriginConfig{
			{Protocol: "http", Address: addrA, HostHeader: "a.internal", Weight: 1},
			{Protocol: "http", Address: addrB, HostHeader: "b.internal", Weight: 1},
		}, basePolicy)

		seen := map[string]int{}
		for range 6 {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/rr", nil, nil)
			if r.status != http.StatusOK {
				t.Fatalf("status=%d", r.status)
			}
			if r.header.Get("X-Seen-Token") != "edge-secret-42" {
				t.Fatalf("OriginPolicy.Headers not injected: %q", r.header.Get("X-Seen-Token"))
			}
			body := string(r.body)
			seen[body]++
			wantHost := strings.ToLower(body) + ".internal"
			if r.header.Get("X-Seen-Host") != wantHost {
				t.Fatalf("HostHeader for %s = %q want %q", body, r.header.Get("X-Seen-Host"), wantHost)
			}
		}
		if seen["A"] != 3 || seen["B"] != 3 {
			t.Fatalf("round_robin distribution=%v want A=3 B=3", seen)
		}
	})

	t.Run("weighted_round_robin_3_to_1", func(t *testing.T) {
		apply("weighted_round_robin", []OriginConfig{
			{Protocol: "http", Address: addrA, Weight: 3},
			{Protocol: "http", Address: addrB, Weight: 1},
		}, basePolicy)

		seen := map[string]int{}
		for range 8 {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/wrr", nil, nil)
			seen[string(r.body)]++
		}
		if seen["A"] != 6 || seen["B"] != 2 {
			t.Fatalf("weighted_round_robin distribution=%v want A=6 B=2", seen)
		}
	})

	t.Run("first_always_picks_first_healthy", func(t *testing.T) {
		apply("first", []OriginConfig{
			{Protocol: "http", Address: addrA, Weight: 1},
			{Protocol: "http", Address: addrB, Weight: 1},
		}, basePolicy)

		for range 5 {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/first", nil, nil)
			if string(r.body) != "A" {
				t.Fatalf("first picked %q want A", r.body)
			}
		}
	})

	t.Run("ip_hash_is_sticky_for_client_ip", func(t *testing.T) {
		apply("ip_hash", []OriginConfig{
			{Protocol: "http", Address: addrA, Weight: 1},
			{Protocol: "http", Address: addrB, Weight: 1},
			{Protocol: "http", Address: addrC, Weight: 1},
		}, basePolicy)

		firstBody := string(requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/hash", nil, nil).body)
		for range 6 {
			got := string(requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/hash", nil, nil).body)
			if got != firstBody {
				t.Fatalf("ip_hash switched from %q to %q", firstBody, got)
			}
		}
	})

	t.Run("least_conn_prefers_idle_origin", func(t *testing.T) {
		apply("least_conn", []OriginConfig{
			{Protocol: "http", Address: addrA, Weight: 1},
			{Protocol: "http", Address: addrB, Weight: 1},
		}, basePolicy)

		// Hold an in-flight connection on origin A.
		gate := make(chan struct{})
		gateMu.Lock()
		aSlowGate = gate
		gateMu.Unlock()
		defer func() {
			gateMu.Lock()
			aSlowGate = nil
			gateMu.Unlock()
			close(gate)
		}()

		inflightDone := make(chan string, 1)
		go func() {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/slow-a", nil, nil)
			inflightDone <- string(r.body)
		}()
		beforeA := aCount.Load()
		waitUntil(t, 3*time.Second, "origin A to hold active connection", func() bool {
			return aCount.Load() > beforeA
		})

		// While A has 1 active request, least_conn must route new requests to B (0 active).
		for range 3 {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/fast", nil, nil)
			if string(r.body) != "B" {
				t.Fatalf("least_conn routed to %q while A was busy, want B", r.body)
			}
		}
	})

	t.Run("random_visits_multiple_origins", func(t *testing.T) {
		apply("random", []OriginConfig{
			{Protocol: "http", Address: addrA, Weight: 1},
			{Protocol: "http", Address: addrB, Weight: 1},
		}, basePolicy)

		seen := map[string]int{}
		for range 24 {
			r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/rand", nil, nil)
			seen[string(r.body)]++
		}
		if seen["A"] == 0 || seen["B"] == 0 {
			t.Fatalf("random scheduler did not visit both origins: %v", seen)
		}
	})

	t.Run("priority_tier_failover_and_origin_metrics", func(t *testing.T) {
		origingovernance.ResetMetrics()
		aFail.Store(false)
		priorityPolicy := basePolicy
		priorityPolicy.PassiveHealth = edgeprotocol.OriginPassiveHealthConfig{
			Enabled:         true,
			FailDurationMS:  250,
			MaxFails:        1,
			UnhealthyStatus: []int{http.StatusServiceUnavailable},
		}
		priorityPolicy.Retry = edgeprotocol.OriginRetryConfig{Retries: 1, TryDurationMS: 1000, TryIntervalMS: 20}
		apply("round_robin", []OriginConfig{
			{Protocol: "http", Address: addrA, Priority: 0, Weight: 1},
			{Protocol: "http", Address: addrB, Priority: 10, Weight: 1},
		}, priorityPolicy)

		// Healthy primary tier (Priority 0) receives 100% traffic.
		for range 4 {
			if r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/prio", nil, nil); string(r.body) != "A" {
				t.Fatalf("primary healthy got %q want A", r.body)
			}
		}

		// Primary fails with 503 -> retried & ejected -> backup tier (Priority 10) serves seamlessly.
		aFail.Store(true)
		rFailover := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/prio", nil, nil)
		if rFailover.status != http.StatusOK || string(rFailover.body) != "B" {
			t.Fatalf("priority failover got status=%d body=%q want 200 B", rFailover.status, rFailover.body)
		}

		// Snapshot origin governance metrics and verify both origins recorded accurately.
		metrics := map[string]origingovernance.Metric{}
		for _, m := range origingovernance.SnapshotAndReset() {
			if m.SiteID == "site-origin-sched" {
				metrics[m.OriginAddress] = m
			}
		}
		mA, okA := metrics["tcp4/"+addrA]
		mB, okB := metrics["tcp4/"+addrB]
		if !okA || !okB {
			t.Fatalf("missing origin metrics: got keys=%v", metrics)
		}
		if mA.Requests < 5 || mA.Errors < 1 || mA.ErrorRate <= 0 {
			t.Fatalf("unexpected primary metric: %+v", mA)
		}
		if mB.Requests < 1 || mB.Errors != 0 {
			t.Fatalf("unexpected backup metric: %+v", mB)
		}

		// Recover primary after fail_duration and verify traffic returns to Priority 0.
		aFail.Store(false)
		time.Sleep(320 * time.Millisecond)
		if r := requestEdgeRaw(t, port, "origin-sched.example.test", http.MethodGet, "/prio", nil, nil); string(r.body) != "A" {
			t.Fatalf("expected recovery back to priority 0 origin A, got %q", r.body)
		}
	})
}
