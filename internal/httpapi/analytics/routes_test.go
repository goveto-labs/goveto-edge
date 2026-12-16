package analytics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/redis/go-redis/v9"

	"goveto-edge/internal/analytics"
	"goveto-edge/internal/auth"
)

// lockedRecorder serializes handler writes against test-side reads.
type lockedRecorder struct {
	mu  sync.Mutex
	rec *httptest.ResponseRecorder
}

func (l *lockedRecorder) Header() http.Header { return l.rec.Header() }

func (l *lockedRecorder) WriteHeader(code int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rec.WriteHeader(code)
}

func (l *lockedRecorder) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rec.Write(p)
}

func (l *lockedRecorder) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rec.Flush()
}

func (l *lockedRecorder) body() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rec.Body.String()
}

func (l *lockedRecorder) status() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.rec.Code
}

func TestLiveLogsIgnoresInvalidCursor(t *testing.T) {
	store := analytics.NewStore(nil, 0)
	e := echo.New()
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogs(store))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
	req.Header.Set("Last-Event-ID", "bogus-cursor")
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	rec := &lockedRecorder{rec: httptest.NewRecorder()}

	done := make(chan struct{})
	go func() { defer close(done); e.ServeHTTP(rec, req.WithContext(ctx)) }()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(rec.body(), "event: ready") {
		if time.Now().After(deadline) {
			t.Fatalf("invalid cursor was not ignored; body=%q", rec.body())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if code := rec.status(); code != http.StatusOK {
		t.Fatalf("status=%d body=%q", code, rec.body())
	}
}

// deadlineRecorder captures SetWriteDeadline calls so tests can assert that
// long-lived handlers lift the server-wide write timeout.
type deadlineRecorder struct {
	mu          sync.Mutex
	header      http.Header
	status      int
	body        strings.Builder
	deadlineSet bool
	deadline    time.Time
}

func (r *deadlineRecorder) Header() http.Header { return r.header }

func (r *deadlineRecorder) WriteHeader(status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status == 0 {
		r.status = status
	}
}

func (r *deadlineRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.body.Write(p)
}

func (r *deadlineRecorder) Flush() {}

func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deadlineSet = true
	r.deadline = deadline
	return nil
}

func (r *deadlineRecorder) currentStatus() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

func (r *deadlineRecorder) deadlineCleared() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.deadlineSet && r.deadline.IsZero()
}

func TestLiveLogsClearsServerWriteDeadline(t *testing.T) {
	store := analytics.NewStore(nil, 0)
	e := echo.New()
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogs(store))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	rec := &deadlineRecorder{header: http.Header{}}

	done := make(chan struct{})
	go func() { defer close(done); e.ServeHTTP(rec, req.WithContext(ctx)) }()
	wait := time.Now().Add(2 * time.Second)
	for rec.currentStatus() == 0 {
		if time.Now().After(wait) {
			t.Fatal("handler did not start the stream")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if !rec.deadlineCleared() {
		t.Fatal("liveLogs did not clear the write deadline; the 30s server-wide HTTP_WRITE_TIMEOUT will sever the stream")
	}
}

func startStreamRequest(t *testing.T, e *echo.Echo, remoteAddr, apiKeyID string) (*lockedRecorder, context.CancelFunc, <-chan struct{}) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
	req.RemoteAddr = remoteAddr
	if apiKeyID != "" {
		req.Header.Set("X-Test-API-Key", apiKeyID)
	}
	ctx, cancel := context.WithCancel(req.Context())
	rec := &lockedRecorder{rec: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.ServeHTTP(rec, req.WithContext(ctx))
	}()
	return rec, cancel, done
}

func waitForReady(t *testing.T, rec *lockedRecorder) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(rec.body(), "event: ready") {
		if time.Now().After(deadline) {
			t.Fatalf("stream did not become ready; status=%d body=%q", rec.status(), rec.body())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestLiveLogsEnforcesPerPrincipalAndGlobalLimitsAndReleasesSlots(t *testing.T) {
	store := analytics.NewStore(nil, 0)
	limiter := newLiveStreamLimiter(3, 2)
	e := echo.New()
	e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if keyID := c.Request().Header.Get("X-Test-API-Key"); keyID != "" {
				auth.SetCurrentAPIKey(c, &auth.APIKeyPrincipal{KeyID: keyID})
			}
			return next(c)
		}
	})
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogsWithLimiter(store, limiter))

	// Principal A opens 2 streams (reaches per-principal cap = 2).
	recA1, cancelA1, doneA1 := startStreamRequest(t, e, "192.0.2.1:1001", "key-a")
	waitForReady(t, recA1)
	recA2, cancelA2, doneA2 := startStreamRequest(t, e, "192.0.2.1:1002", "key-a")
	waitForReady(t, recA2)

	// Principal A's 3rd concurrent stream must be rejected with 429 + Retry-After.
	reqA3 := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
	reqA3.RemoteAddr = "192.0.2.1:1003"
	reqA3.Header.Set("X-Test-API-Key", "key-a")
	recA3 := httptest.NewRecorder()
	e.ServeHTTP(recA3, reqA3)
	if recA3.Code != http.StatusTooManyRequests {
		t.Fatalf("per-principal excess status=%d, want 429", recA3.Code)
	}
	if recA3.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}

	// Principal B can still open 1 stream (reaches global cap = 3).
	recB1, cancelB1, doneB1 := startStreamRequest(t, e, "192.0.2.2:2001", "key-b")
	waitForReady(t, recB1)

	// Principal C must now hit the global cap = 3 with 429.
	reqC1 := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
	reqC1.RemoteAddr = "192.0.2.3:3001"
	reqC1.Header.Set("X-Test-API-Key", "key-c")
	recC1 := httptest.NewRecorder()
	e.ServeHTTP(recC1, reqC1)
	if recC1.Code != http.StatusTooManyRequests {
		t.Fatalf("global excess status=%d, want 429", recC1.Code)
	}

	// Disconnect one of Principal A's streams; slot must be freed for Principal A and global pool.
	cancelA1()
	<-doneA1

	recA4, cancelA4, doneA4 := startStreamRequest(t, e, "192.0.2.1:1004", "key-a")
	waitForReady(t, recA4)

	cancelA2()
	cancelB1()
	cancelA4()
	<-doneA2
	<-doneB1
	<-doneA4

	if active := limiter.active(); active != 0 {
		t.Fatalf("limiter.active()=%d after all streams closed, want 0", active)
	}
}

func TestLiveLogsReleasesSlotWhenSubscribeFails(t *testing.T) {
	// Point to a closed port so SubscribeFrom fails with an error and returns 503.
	redisClient := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6399"})
	t.Cleanup(func() { redisClient.Close() })
	store := analytics.NewStore(nil, 50*time.Millisecond, redisClient)
	t.Cleanup(store.Close)

	limiter := newLiveStreamLimiter(1, 1)
	e := echo.New()
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogsWithLimiter(store, limiter))

	for i := range 2 {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
		req.RemoteAddr = "192.0.2.9:4000"
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("attempt %d status=%d, want 503 (slot must not leak on subscribe error)", i, rec.Code)
		}
	}
	if active := limiter.active(); active != 0 {
		t.Fatalf("limiter.active()=%d, want 0", active)
	}
}

func TestLiveLogsLimiterConcurrentRace(t *testing.T) {
	store := analytics.NewStore(nil, 0)
	limiter := newLiveStreamLimiter(4, 2)
	e := echo.New()
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogsWithLimiter(store, limiter))

	const workers = 16
	var accepted, rejected atomic.Int64
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/v1/clusters/cluster-1/analytics/logs/stream", nil)
			req.RemoteAddr = "192.0.2." + string(rune('1'+(idx%5))) + ":5000"
			ctx, cancel := context.WithCancel(req.Context())
			rec := &lockedRecorder{rec: httptest.NewRecorder()}
			done := make(chan struct{})
			go func() {
				defer close(done)
				e.ServeHTTP(rec, req.WithContext(ctx))
			}()
			deadline := time.Now().Add(2 * time.Second)
			for rec.status() == 0 && !strings.Contains(rec.body(), "event: ready") {
				if time.Now().After(deadline) {
					break
				}
				time.Sleep(2 * time.Millisecond)
			}
			cancel()
			<-done
			switch rec.status() {
			case http.StatusOK:
				accepted.Add(1)
			case http.StatusTooManyRequests:
				rejected.Add(1)
			default:
				t.Errorf("worker %d unexpected status=%d", idx, rec.status())
			}
		}(i)
	}
	wg.Wait()
	if accepted.Load() == 0 {
		t.Fatal("expected at least one stream to be accepted")
	}
	if active := limiter.active(); active != 0 {
		t.Fatalf("limiter.active()=%d after concurrent burst, want 0", active)
	}
}
