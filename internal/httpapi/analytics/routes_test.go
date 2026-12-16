package analytics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/analytics"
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
