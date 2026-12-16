package govetocache

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"goveto-edge/caddy/simplefs"
	"goveto-edge/internal/cacherange"
	"goveto-edge/internal/policy"
)

func TestCacheKeyIsUnambiguousAndPreservesRawQuery(t *testing.T) {
	handler := Handler{
		SiteID: "site", KeyParts: []string{
			policy.CacheKeyPartMethod, policy.CacheKeyPartHost, policy.CacheKeyPartPath, policy.CacheKeyPartQuery,
		}, KeyHeaders: []string{"X-Key"},
	}
	first := &http.Request{Method: "GET", Host: "example.test", URL: &url.URL{Path: "/a", RawQuery: "a=1&b=2"}, Header: http.Header{"X-Key": {"bc"}}}
	second := &http.Request{Method: "GET", Host: "example.test", URL: &url.URL{Path: "/a", RawQuery: "b=2&a=1"}, Header: http.Header{"X-Key": {"b", "c"}}}
	if handler.cacheKey(first, nil) == handler.cacheKey(second, nil) {
		t.Fatal("distinct header value boundaries produced the same key")
	}
}

func TestCacheKeySortsQueryParameters(t *testing.T) {
	handler := Handler{
		SiteID: "site", KeyParts: []string{policy.CacheKeyPartQuery}, KeyQueryNormalize: true,
	}
	first := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "b=2&a=1"}}
	second := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "a=1&b=2"}}
	if handler.cacheKey(first, nil) != handler.cacheKey(second, nil) {
		t.Fatalf("disordered query strings did not collapse: %q vs %q", handler.cacheKey(first, nil), handler.cacheKey(second, nil))
	}
}

func TestCacheKeyQueryExcludeDropsTrackingParameters(t *testing.T) {
	handler := Handler{
		SiteID: "site", KeyParts: []string{policy.CacheKeyPartQuery},
		KeyQueryNormalize: true, KeyQueryExclude: []string{"utm_*"},
	}
	clean := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "a=1"}}
	tracked := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "a=1&utm_source=newsletter"}}
	if handler.cacheKey(clean, nil) != handler.cacheKey(tracked, nil) {
		t.Fatalf("utm wildcard exclude did not collapse keys: %q vs %q", handler.cacheKey(clean, nil), handler.cacheKey(tracked, nil))
	}
}

func TestCacheKeyQueryIncludeWhitelistsParameters(t *testing.T) {
	handler := Handler{
		SiteID: "site", KeyParts: []string{policy.CacheKeyPartQuery},
		KeyQueryNormalize: true, KeyQueryInclude: []string{"id"},
	}
	first := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "id=1&utm_source=x"}}
	second := &http.Request{Method: "GET", URL: &url.URL{Path: "/a", RawQuery: "id=1"}}
	if handler.cacheKey(first, nil) != handler.cacheKey(second, nil) {
		t.Fatalf("include whitelist did not drop unlisted params: %q vs %q", handler.cacheKey(first, nil), handler.cacheKey(second, nil))
	}
}

func TestCacheKeyCookiesParticipateWhenConfigured(t *testing.T) {
	handler := Handler{
		SiteID: "site", KeyParts: []string{policy.CacheKeyPartPath}, KeyCookies: []string{"session"},
	}
	base := &http.Request{Method: "GET", URL: &url.URL{Path: "/a"}, Header: http.Header{"Cookie": {"session=abc; tracking=1"}}}
	other := &http.Request{Method: "GET", URL: &url.URL{Path: "/a"}, Header: http.Header{"Cookie": {"session=def; tracking=1"}}}
	none := &http.Request{Method: "GET", URL: &url.URL{Path: "/a"}}
	if handler.cacheKey(base, nil) == handler.cacheKey(other, nil) {
		t.Fatal("distinct configured cookie values produced the same key")
	}
	if handler.cacheKey(base, nil) == handler.cacheKey(none, nil) {
		t.Fatal("configured cookie presence did not vary the key")
	}
}

func TestVaryMergesConfiguredHeadersAndIgnoresCompression(t *testing.T) {
	handler := Handler{KeyHeaders: []string{"X-Configured", "Accept-Encoding"}}
	request := &http.Request{Header: http.Header{
		"X-Configured": {"a"}, "X-Origin-Vary": {"b"}, "Accept-Encoding": {"gzip"},
	}}
	varied, ok := handler.variedHeaders(request, http.Header{"Vary": {"X-Origin-Vary, Accept-Encoding"}})
	if !ok || varied.Get("X-Configured") != "a" || varied.Get("X-Origin-Vary") != "b" || varied.Get("Accept-Encoding") != "" {
		t.Fatalf("unexpected varied headers: %#v", varied)
	}
	if _, ok = handler.variedHeaders(request, http.Header{"Vary": {"*"}}); ok {
		t.Fatal("Vary: * was accepted")
	}
}

func TestHiddenHashedKeyIsNotExposed(t *testing.T) {
	handler := Handler{HashKey: true, HideKey: true, XCache: true, Debug: true}
	raw := strings.Repeat("secret", 32)
	if key := handler.storageKey(raw); len(key) != 64 || strings.Contains(key, raw) {
		t.Fatalf("unexpected hashed key %q", key)
	}
	header := http.Header{}
	handler.setResultHeaders(header, "HIT", raw, 30)
	if strings.Contains(header.Get("Cache-Status"), "key=") || header.Get("X-Cache") != "HIT" {
		t.Fatalf("hidden result headers: %#v", header)
	}
}

func TestDebugModeControlsCacheStatus(t *testing.T) {
	raw := "method:GET host:example.test path:/asset"
	off := Handler{XCache: true, Age: true}
	header := http.Header{}
	off.setResultHeaders(header, "HIT", raw, 30)
	if header.Get("Cache-Status") != "" || header.Get("X-Cache") != "HIT" || header.Get("Age") != "0" {
		t.Fatalf("production headers leaked debug status: %#v", header)
	}
	on := Handler{XCache: true, Age: true, Debug: true}
	header = http.Header{}
	on.setResultHeaders(header, "HIT", raw, 30)
	status := header.Get("Cache-Status")
	if !strings.Contains(status, "hit") || !strings.Contains(status, "ttl=30") || !strings.Contains(status, "key=") {
		t.Fatalf("debug Cache-Status missing detail: %q", status)
	}
}

func TestCustomSurrogateHeaderIsStoredWithoutLeakingAlias(t *testing.T) {
	handler := Handler{SurrogateKeyHeader: "X-Cache-Tags"}
	header := http.Header{"X-Cache-Tags": {"one two"}}
	stored := handler.cacheStorageHeader(header)
	if stored.Get("Surrogate-Key") != "one two" || header.Get("Surrogate-Key") != "" {
		t.Fatalf("custom surrogate storage headers: original=%v stored=%v", header, stored)
	}
	groups := surrogateGroups(header, handler.SurrogateKeyHeader)
	if len(groups) != 2 || groups[0] != "one" || groups[1] != "two" {
		t.Fatalf("custom surrogate groups=%v", groups)
	}
}

func FuzzCacheControlParser(f *testing.F) {
	for _, seed := range []string{"public, max-age=60", `private, foo=\"a,b\"`, "no-store", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		parts := splitCacheControl(value)
		if len(parts) == 0 {
			t.Fatal("parser returned no parts")
		}
		_ = hasDirective(value, "no-store")
		_ = replaceDirective(value, "s-maxage", "1")
	})
}

type recordedWrite struct {
	status int
	header http.Header
}

type recordingWriter struct {
	header http.Header
	writes []recordedWrite
}

type streamingWriter struct {
	header http.Header
	status chan int
	body   chan string
}

func (w *streamingWriter) Header() http.Header    { return w.header }
func (w *streamingWriter) WriteHeader(status int) { w.status <- status }
func (w *streamingWriter) Write(value []byte) (int, error) {
	w.body <- string(value)
	return len(value), nil
}

func (w *recordingWriter) Header() http.Header { return w.header }

func (w *recordingWriter) Write(value []byte) (int, error) { return len(value), nil }

func (w *recordingWriter) WriteHeader(status int) {
	w.writes = append(w.writes, recordedWrite{status: status, header: w.header.Clone()})
}

func TestCapturedResponseForwards1xxToDownstream(t *testing.T) {
	downstream := &recordingWriter{header: http.Header{}}
	captured, err := newCapturedResponse(t.TempDir(), downstream)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()

	// Mirror Caddy's Got1xxResponse hook: copy 1xx headers in, WriteHeader, clear.
	captured.Header().Set("Link", "</style.css>; rel=preload")
	captured.WriteHeader(http.StatusEarlyHints)
	clear(captured.Header())
	if len(downstream.Header()) != 0 {
		t.Fatalf("1xx headers leaked into downstream header map: %#v", downstream.Header())
	}

	captured.Header().Set("Content-Type", "text/html")
	captured.WriteHeader(http.StatusOK)
	if err := captured.WriteResponse(downstream); err != nil {
		t.Fatal(err)
	}

	if len(downstream.writes) != 2 {
		t.Fatalf("downstream writes=%v", downstream.writes)
	}
	if downstream.writes[0].status != http.StatusEarlyHints || downstream.writes[0].header.Get("Link") == "" {
		t.Fatalf("103 not forwarded with its headers: %+v", downstream.writes[0])
	}
	if downstream.writes[1].status != http.StatusOK || downstream.writes[1].header.Get("Content-Type") != "text/html" {
		t.Fatalf("final response not forwarded: %+v", downstream.writes[1])
	}
	if captured.Status() != http.StatusOK {
		t.Fatalf("captured status=%d, want 200", captured.Status())
	}
}

func TestCapturedResponseDrops1xxWithoutDownstream(t *testing.T) {
	captured, err := newCapturedResponse(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()

	captured.WriteHeader(http.StatusEarlyHints)
	captured.WriteHeader(http.StatusOK)

	if captured.Status() != http.StatusOK {
		t.Fatalf("captured status=%d, want 200", captured.Status())
	}
	if captured.wrote1xx {
		t.Fatal("wrote1xx should stay false without downstream")
	}
}

func TestCapturedResponseForwardsMultiple1xx(t *testing.T) {
	downstream := &recordingWriter{header: http.Header{}}
	captured, err := newCapturedResponse(t.TempDir(), downstream)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()

	captured.Header().Set("Link", "</a.css>; rel=preload")
	captured.WriteHeader(http.StatusEarlyHints)
	clear(captured.Header())
	captured.Header().Set("Link", "</b.js>; rel=preload")
	captured.WriteHeader(http.StatusEarlyHints)
	clear(captured.Header())

	captured.Header().Set("Content-Type", "text/html")
	captured.WriteHeader(http.StatusOK)
	if err := captured.WriteResponse(downstream); err != nil {
		t.Fatal(err)
	}

	if !captured.wrote1xx {
		t.Fatal("wrote1xx=false, want true")
	}
	if len(downstream.writes) != 3 {
		t.Fatalf("downstream writes=%v", downstream.writes)
	}
	if downstream.writes[0].status != http.StatusEarlyHints || downstream.writes[0].header.Get("Link") != "</a.css>; rel=preload" {
		t.Fatalf("first 103: %+v", downstream.writes[0])
	}
	if downstream.writes[1].status != http.StatusEarlyHints || downstream.writes[1].header.Get("Link") != "</b.js>; rel=preload" {
		t.Fatalf("second 103: %+v", downstream.writes[1])
	}
	if downstream.writes[2].status != http.StatusOK {
		t.Fatalf("final response: %+v", downstream.writes[2])
	}
}

func TestCapturedResponseLatches101WithoutForwarding(t *testing.T) {
	downstream := &recordingWriter{header: http.Header{}}
	captured, err := newCapturedResponse(t.TempDir(), downstream)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()

	captured.Header().Set("Connection", "Upgrade")
	captured.WriteHeader(http.StatusSwitchingProtocols)

	if captured.Status() != http.StatusSwitchingProtocols {
		t.Fatalf("captured status=%d, want 101", captured.Status())
	}
	if captured.wrote1xx {
		t.Fatal("101 must not be treated as forwarded informational")
	}
	if len(downstream.writes) != 0 {
		t.Fatalf("101 must not be forwarded as interim: %v", downstream.writes)
	}

	// Final-status latch: later WriteHeader is ignored.
	captured.WriteHeader(http.StatusOK)
	if captured.Status() != http.StatusSwitchingProtocols {
		t.Fatalf("captured status=%d after second WriteHeader, want 101", captured.Status())
	}
}

func TestCapturedResponseIgnores1xxAfterFinalStatus(t *testing.T) {
	downstream := &recordingWriter{header: http.Header{}}
	captured, err := newCapturedResponse(t.TempDir(), downstream)
	if err != nil {
		t.Fatal(err)
	}
	defer captured.Close()

	captured.WriteHeader(http.StatusOK)
	captured.Header().Set("Link", "</late.css>; rel=preload")
	captured.WriteHeader(http.StatusEarlyHints)

	if captured.Status() != http.StatusOK {
		t.Fatalf("captured status=%d, want 200", captured.Status())
	}
	if captured.wrote1xx {
		t.Fatal("1xx after final status must not mark wrote1xx")
	}
	if len(downstream.writes) != 0 {
		t.Fatalf("1xx after final status must not reach downstream: %v", downstream.writes)
	}
}

func TestFetchAndServeDoesNotRetryOriginAfter1xxOnWriteError(t *testing.T) {
	storage, err := simplefs.Acquire(simplefs.Config{Path: t.TempDir(), MaxSizeBytes: 1 << 20}, zap.NewNop().Sugar())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })

	var calls atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calls.Add(1)
		w.Header().Set("Link", "</app.js>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		clear(w.Header())
		// Same-package probe: break the capture file so Write sets writeErr.
		if captured, ok := w.(*capturedResponse); ok {
			_ = captured.file.Close()
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})

	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	downstream := &recordingWriter{header: http.Header{}}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/"}, Header: http.Header{}}

	if err := handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("origin calls=%d, want 1 (no retry after 1xx)", got)
	}
	if len(downstream.writes) != 2 {
		t.Fatalf("downstream writes=%v", downstream.writes)
	}
	if downstream.writes[0].status != http.StatusEarlyHints {
		t.Fatalf("first write=%+v, want 103", downstream.writes[0])
	}
	if downstream.writes[1].status != http.StatusOK {
		t.Fatalf("final write=%+v, want streamed 200", downstream.writes[1])
	}
}

func TestFetchAndServeStreamsBeforeOriginCompletes(t *testing.T) {
	storage, err := simplefs.Acquire(simplefs.Config{Path: t.TempDir(), MaxSizeBytes: 1 << 20}, zap.NewNop().Sugar())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })

	releaseOrigin := make(chan struct{})
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("first"))
		<-releaseOrigin
		_, _ = w.Write([]byte("second"))
		return nil
	})

	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	downstream := &streamingWriter{header: http.Header{}, status: make(chan int, 1), body: make(chan string, 2)}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/"}, Header: http.Header{}}
	done := make(chan error, 1)
	go func() {
		done <- handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{})
	}()

	select {
	case status := <-downstream.status:
		if status != http.StatusOK {
			t.Fatalf("status=%d, want 200", status)
		}
	case <-time.After(time.Second):
		t.Fatal("response headers were buffered until origin completion")
	}
	select {
	case body := <-downstream.body:
		if body != "first" {
			t.Fatalf("first body chunk=%q", body)
		}
	case <-time.After(time.Second):
		t.Fatal("response body was buffered until origin completion")
	}
	close(releaseOrigin)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if body := <-downstream.body; body != "second" {
		t.Fatalf("second body chunk=%q", body)
	}
}

func TestFetchAndServeBuffersWhileStaleFallbackIsPossible(t *testing.T) {
	storage, _ := newTestCache(t)

	releaseOrigin := make(chan struct{})
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("first"))
		<-releaseOrigin
		_, _ = w.Write([]byte("second"))
		return nil
	})

	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60, StaleIfErrorTTL: 60}
	downstream := &streamingWriter{header: http.Header{}, status: make(chan int, 1), body: make(chan string, 2)}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/"}, Header: http.Header{}}
	stale := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	done := make(chan error, 1)
	go func() {
		done <- handler.fetchAndServe(downstream, req, next, "raw", "base", stale, simplefs.LookupMetadata{FreshUntil: time.Now()})
	}()

	select {
	case status := <-downstream.status:
		t.Fatalf("response status %d was streamed before stale fallback was resolved", status)
	case <-time.After(50 * time.Millisecond):
	}
	close(releaseOrigin)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if status := <-downstream.status; status != http.StatusOK {
		t.Fatalf("status=%d, want 200", status)
	}
}

func TestFetchAndServeDoesNotRetryAfterStreamingOnCaptureError(t *testing.T) {
	storage, err := simplefs.Acquire(simplefs.Config{Path: t.TempDir(), MaxSizeBytes: 1 << 20}, zap.NewNop().Sugar())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })

	var calls atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calls.Add(1)
		if captured, ok := w.(*capturedResponse); ok {
			_ = captured.file.Close()
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})

	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	downstream := &recordingWriter{header: http.Header{}}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/"}, Header: http.Header{}}

	if err := handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("origin calls=%d, want 1 after response streaming starts", got)
	}
	if len(downstream.writes) != 1 || downstream.writes[0].status != http.StatusOK {
		t.Fatalf("downstream writes=%v", downstream.writes)
	}
}

type failAfterWriter struct {
	header http.Header
	n      int
}

func (w *failAfterWriter) Header() http.Header { return w.header }
func (w *failAfterWriter) WriteHeader(int)     {}
func (w *failAfterWriter) Write(p []byte) (int, error) {
	w.n++
	if w.n > 1 {
		return 0, errors.New("client gone")
	}
	return len(p), nil
}

func newTestCache(t *testing.T, stale ...time.Duration) (*simplefs.Storage, string) {
	t.Helper()
	dir := t.TempDir()
	t.Cleanup(simplefs.OverrideDiskUsageForTesting(dir, 1<<40, 0))
	config := simplefs.Config{Path: dir, MaxSizeBytes: 1 << 20}
	if len(stale) > 0 {
		config.Stale = stale[0]
	}
	storage, err := simplefs.Acquire(config, zap.NewNop().Sugar())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = storage.Close() })
	return storage, dir
}

func lookupFresh(t *testing.T, storage *simplefs.Storage, baseKey string, req *http.Request) *http.Response {
	t.Helper()
	lookup := &http.Request{Method: req.Method, Host: req.Host, URL: req.URL, Header: http.Header{}}
	fresh, stale, _ := storage.LookupEntry(baseKey, lookup)
	if stale != nil {
		_ = stale.Body.Close()
	}
	return fresh
}

func assertNoBodyObjects(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "body-") || strings.Contains(name, ".tmp-") || strings.HasPrefix(name, ".goveto-origin-") {
			t.Fatalf("leftover cache file %s", name)
		}
	}
}

func TestEncodeSessionCommitsKnownLengthObject(t *testing.T) {
	storage, _ := newTestCache(t)

	headerBytes, err := serializedHeader(http.StatusOK, http.Header{"Content-Type": {"text/plain"}}, 4, http.MethodGet)
	if err != nil {
		t.Fatal(err)
	}
	sess := startEncodeSession(func(source io.Reader) error {
		return storage.PutReader("base", "varied", source, uint64(len(headerBytes))+4, nil, nil, "", time.Minute, "real")
	}, headerBytes, nil)
	sess.tryWrite([]byte("body"))
	if err := sess.finish(); err != nil {
		t.Fatalf("encode finish: %v", err)
	}
	fresh, stale, _ := storage.LookupEntry("base", &http.Request{Method: http.MethodGet, Header: http.Header{}})
	if stale != nil {
		_ = stale.Body.Close()
	}
	if fresh == nil {
		t.Fatal("encode session did not publish an object")
	}
	defer fresh.Body.Close()
	body, err := io.ReadAll(fresh.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "body" {
		t.Fatalf("cached body=%q", body)
	}
}

func TestServeHTTPStreamEncodeIsHitOnSecondRequest(t *testing.T) {
	storage, _ := newTestCache(t)

	var origin atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		origin.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60, XCache: true}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
	req.Host = "example.test"
	first := httptest.NewRecorder()
	if err := handler.ServeHTTP(first, req, next); err != nil {
		t.Fatal(err)
	}
	if first.Header().Get("X-Cache") != "MISS" || first.Body.String() != "body" {
		t.Fatalf("first response cache=%q body=%q", first.Header().Get("X-Cache"), first.Body.String())
	}
	second := httptest.NewRecorder()
	if err := handler.ServeHTTP(second, req, next); err != nil {
		t.Fatal(err)
	}
	if second.Header().Get("X-Cache") != "HIT" || second.Body.String() != "body" {
		t.Fatalf("second response cache=%q body=%q origin=%d", second.Header().Get("X-Cache"), second.Body.String(), origin.Load())
	}
	if origin.Load() != 1 {
		t.Fatalf("origin calls=%d, want 1", origin.Load())
	}
}

func TestFetchAndServeDoesNotCommitIncompleteOrigin(t *testing.T) {
	storage, dir := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("four"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	if err := handler.fetchAndServe(&recordingWriter{header: http.Header{}}, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if fresh := lookupFresh(t, storage, "base", req); fresh != nil {
		_ = fresh.Body.Close()
		t.Fatal("incomplete origin body was cached")
	}
	assertNoBodyObjects(t, dir)
}

func TestFetchAndServeCachesAfterDownstreamDisconnect(t *testing.T) {
	storage, _ := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("12345")); err != nil {
			return err
		}
		_, err := w.Write([]byte("67890"))
		return err
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	if err := handler.fetchAndServe(&failAfterWriter{header: http.Header{}}, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil && err.Error() != "client gone" {
		t.Fatal(err)
	}
	fresh := lookupFresh(t, storage, "base", req)
	if fresh == nil {
		t.Fatal("complete origin response was not cached after client disconnect")
	}
	defer fresh.Body.Close()
	body, err := io.ReadAll(fresh.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "1234567890" {
		t.Fatalf("cached body=%q", body)
	}
}

func TestFetchAndServeDoesNotCommitContentLengthMismatch(t *testing.T) {
	storage, dir := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("toolong"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	if err := handler.fetchAndServe(&recordingWriter{header: http.Header{}}, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if fresh := lookupFresh(t, storage, "base", req); fresh != nil {
		_ = fresh.Body.Close()
		t.Fatal("overlong origin body was cached")
	}
	assertNoBodyObjects(t, dir)
}

func TestFetchAndServeForwardsTrailersWithoutStreamEncode(t *testing.T) {
	storage, _ := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.Header().Set("Trailer", "X-Trace")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("body")); err != nil {
			return err
		}
		w.Header().Set(http.TrailerPrefix+"X-Trace", "abc")
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	downstream := &recordingWriter{header: http.Header{}}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	if err := handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if got := downstream.Header().Get(http.TrailerPrefix + "X-Trace"); got != "abc" {
		if got = downstream.Header().Get("X-Trace"); got != "abc" {
			t.Fatalf("trailer=%q", got)
		}
	}
	fresh := lookupFresh(t, storage, "base", req)
	if fresh == nil {
		t.Fatal("trailer response was not cached on origin-temp path")
	}
	fresh.Body.Close()
}

func TestFetchAndServeRangeStillBuffersFullObject(t *testing.T) {
	storage, _ := newTestCache(t)

	var calls atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		calls.Add(1)
		if r.Header.Get("Range") != "" {
			t.Fatal("range must be stripped before origin")
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("0123456789"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	req := &http.Request{
		Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"},
		Header: http.Header{"Range": {"bytes=0-3"}},
	}
	req = req.WithContext(cacherange.WithContext(req.Context(), cacherange.Spec{Start: 0, End: 3}))
	downstream := &recordingWriter{header: http.Header{}}
	if err := handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("origin calls=%d", calls.Load())
	}
	fresh := lookupFresh(t, storage, "base", req)
	if fresh == nil {
		t.Fatal("range miss did not store the full object")
	}
	defer fresh.Body.Close()
	body, err := io.ReadAll(fresh.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "0123456789" {
		t.Fatalf("stored body=%q", body)
	}
}

func TestFetchAndServeDropsEncodeWhenQueueSaturated(t *testing.T) {
	old := encodeQueueSlots
	encodeQueueSlots = 0
	t.Cleanup(func() { encodeQueueSlots = old })

	storage, dir := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", "4")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	downstream := &recordingWriter{header: http.Header{}}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	started := time.Now()
	if err := handler.fetchAndServe(downstream, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("saturated encode queue blocked the client")
	}
	if len(downstream.writes) != 1 || downstream.writes[0].status != http.StatusOK {
		t.Fatalf("downstream writes=%v", downstream.writes)
	}
	if fresh := lookupFresh(t, storage, "base", req); fresh != nil {
		_ = fresh.Body.Close()
		t.Fatal("dropped encode must not publish an object")
	}
	assertNoBodyObjects(t, dir)
}

func TestFetchAndServeCachesUnknownLengthViaOriginTemp(t *testing.T) {
	storage, _ := newTestCache(t)

	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("chunked"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
	req := &http.Request{Method: http.MethodGet, Host: "example.test", URL: &url.URL{Path: "/asset"}, Header: http.Header{}}
	if err := handler.fetchAndServe(&recordingWriter{header: http.Header{}}, req, next, "raw", "base", nil, simplefs.LookupMetadata{}); err != nil {
		t.Fatal(err)
	}
	fresh := lookupFresh(t, storage, "base", req)
	if fresh == nil {
		t.Fatal("unknown-length response was not cached")
	}
	defer fresh.Body.Close()
	body, err := io.ReadAll(fresh.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "chunked" {
		t.Fatalf("cached body=%q", body)
	}
}

func expireTestEntry(t *testing.T, handler *Handler, request *http.Request) {
	t.Helper()
	baseKey := handler.storageKey(handler.cacheKey(request, nil))
	// Move freshness into the past while retaining the configured stale window.
	if !handler.storage.Refresh(baseKey, request, -time.Second, nil) {
		t.Fatal("could not expire cached entry")
	}
	fresh, stale, _ := handler.storage.LookupEntry(baseKey, request)
	if fresh != nil {
		_ = fresh.Body.Close()
	}
	if stale != nil {
		_ = stale.Body.Close()
	}
	if fresh != nil || stale == nil {
		t.Fatalf("expected stale entry: fresh=%t stale=%t", fresh != nil, stale != nil)
	}
}

func assertNoCacheEntry(t *testing.T, storage *simplefs.Storage, baseKey string, request *http.Request) {
	t.Helper()
	fresh, stale, _ := storage.LookupEntry(baseKey, request)
	if fresh != nil {
		_ = fresh.Body.Close()
	}
	if stale != nil {
		_ = stale.Body.Close()
	}
	if fresh != nil || stale != nil {
		t.Fatalf("cache entry retained: fresh=%t stale=%t", fresh != nil, stale != nil)
	}
}

func TestRevalidated304PrivateDropsEntry(t *testing.T) {
	storage, _ := newTestCache(t, time.Minute)

	var origin atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		origin.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Length", "4")
		if r.Header.Get("If-None-Match") != "" {
			w.Header().Set("Cache-Control", "private, no-store")
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60, XCache: true}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
	req.Host = "example.test"

	prime := httptest.NewRecorder()
	if err := handler.ServeHTTP(prime, req, next); err != nil {
		t.Fatal(err)
	}
	if prime.Header().Get("X-Cache") != "MISS" || prime.Body.String() != "body" {
		t.Fatalf("prime cache=%q body=%q", prime.Header().Get("X-Cache"), prime.Body.String())
	}
	expireTestEntry(t, handler, req)

	revalidated := httptest.NewRecorder()
	if err := handler.ServeHTTP(revalidated, req, next); err != nil {
		t.Fatal(err)
	}
	if revalidated.Header().Get("X-Cache") != "STALE" || revalidated.Body.String() != "body" {
		t.Fatalf("revalidated cache=%q body=%q", revalidated.Header().Get("X-Cache"), revalidated.Body.String())
	}
	baseKey := handler.storageKey(handler.cacheKey(req, nil))
	assertNoCacheEntry(t, storage, baseKey, req)

	other := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
	other.Host = "example.test"
	other.Header.Set("Cookie", "session=other")
	followup := httptest.NewRecorder()
	if err := handler.ServeHTTP(followup, other, next); err != nil {
		t.Fatal(err)
	}
	if followup.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("followup cache=%q, want MISS after origin marked entry private", followup.Header().Get("X-Cache"))
	}
	if origin.Load() != 3 {
		t.Fatalf("origin calls=%d, want 3", origin.Load())
	}
}

func TestRevalidated304VaryChangeDropsEntry(t *testing.T) {
	storage, _ := newTestCache(t, time.Minute)

	var origin atomic.Int32
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		origin.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-Length", "4")
		if r.Header.Get("If-None-Match") != "" {
			w.Header().Set("Vary", "Cookie")
			w.WriteHeader(http.StatusNotModified)
			return nil
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("body"))
		return nil
	})
	handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60, XCache: true}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
	req.Host = "example.test"

	prime := httptest.NewRecorder()
	if err := handler.ServeHTTP(prime, req, next); err != nil {
		t.Fatal(err)
	}
	if prime.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("prime cache=%q", prime.Header().Get("X-Cache"))
	}
	expireTestEntry(t, handler, req)

	revalidated := httptest.NewRecorder()
	if err := handler.ServeHTTP(revalidated, req, next); err != nil {
		t.Fatal(err)
	}
	if revalidated.Header().Get("X-Cache") != "STALE" {
		t.Fatalf("revalidated cache=%q", revalidated.Header().Get("X-Cache"))
	}
	baseKey := handler.storageKey(handler.cacheKey(req, nil))
	assertNoCacheEntry(t, storage, baseKey, req)

	other := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
	other.Host = "example.test"
	other.Header.Set("Cookie", "session=other")
	followup := httptest.NewRecorder()
	if err := handler.ServeHTTP(followup, other, next); err != nil {
		t.Fatal(err)
	}
	if followup.Header().Get("X-Cache") != "MISS" {
		t.Fatalf("followup cache=%q, want MISS after origin changed Vary", followup.Header().Get("X-Cache"))
	}
	if origin.Load() != 3 {
		t.Fatalf("origin calls=%d, want 3", origin.Load())
	}
}

func TestRefreshDropsEntryOnInadmissible304(t *testing.T) {
	for _, test := range []struct {
		name   string
		header func(http.Header)
	}{
		{
			name: "origin marked private",
			header: func(h http.Header) {
				h.Set("Cache-Control", "private, no-store")
			},
		},
		{
			name: "origin changed vary",
			header: func(h http.Header) {
				h.Set("Vary", "Cookie")
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			storage, _ := newTestCache(t, time.Minute)

			var origin atomic.Int32
			next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				origin.Add(1)
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("ETag", `"v1"`)
				w.Header().Set("Content-Length", "4")
				if r.Header.Get("If-None-Match") != "" {
					test.header(w.Header())
					w.WriteHeader(http.StatusNotModified)
					return nil
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("body"))
				return nil
			})
			handler := &Handler{SiteID: "site", Path: t.TempDir(), storage: storage, DefaultTTL: 60}
			req := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
			req.Host = "example.test"

			prime := httptest.NewRecorder()
			if err := handler.ServeHTTP(prime, req, next); err != nil {
				t.Fatal(err)
			}
			expireTestEntry(t, handler, req)

			baseRaw := handler.cacheKey(req, nil)
			baseKey := handler.storageKey(baseRaw)
			handler.refresh(req, next, baseRaw, baseKey)

			if origin.Load() != 2 {
				t.Fatalf("origin calls=%d, want 2", origin.Load())
			}
			assertNoCacheEntry(t, storage, baseKey, req)
		})
	}
}

func TestUncacheable200DropsStaleEntry(t *testing.T) {
	for _, mode := range []string{"fetch", "refresh"} {
		for _, test := range []struct {
			name         string
			header       http.Header
			maxBodyBytes uint64
		}{
			{name: "private", header: http.Header{"Cache-Control": {"private"}}},
			{name: "no-store", header: http.Header{"Cache-Control": {"no-store"}}},
			{name: "no-cache", header: http.Header{"Cache-Control": {"no-cache"}}},
			{name: "set-cookie", header: http.Header{"Set-Cookie": {"session=private"}}},
			{name: "vary-star", header: http.Header{"Vary": {"*"}}},
			{name: "oversized", maxBodyBytes: 4},
		} {
			t.Run(mode+"/"+test.name, func(t *testing.T) {
				storage, dir := newTestCache(t, time.Minute)
				handler := &Handler{
					SiteID: "site", Path: t.TempDir(), storage: storage,
					DefaultTTL: 60, StaleIfErrorTTL: 60, XCache: true, MaxBodyBytes: test.maxBodyBytes,
				}
				request := httptest.NewRequest(http.MethodGet, "http://example.test/asset", nil)
				var origin atomic.Int32
				next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
					switch origin.Add(1) {
					case 1:
						w.Header().Set("ETag", `"v1"`)
						w.Header().Set("Content-Length", "4")
						_, _ = io.WriteString(w, "body")
					case 2:
						if got := r.Header.Get("If-None-Match"); got != `"v1"` {
							t.Fatalf("revalidation If-None-Match=%q", got)
						}
						transferHeader(w.Header(), test.header)
						w.Header().Set("ETag", `"v2"`)
						w.Header().Set("Content-Length", "7")
						_, _ = io.WriteString(w, "updated")
					default:
						if got := r.Header.Get("If-None-Match"); got != "" {
							t.Fatalf("followup reused removed entry's validator: %q", got)
						}
						w.WriteHeader(http.StatusServiceUnavailable)
						_, _ = io.WriteString(w, "offline")
					}
					return nil
				})

				prime := httptest.NewRecorder()
				if err := handler.ServeHTTP(prime, request, next); err != nil {
					t.Fatal(err)
				}
				if prime.Header().Get("X-Cache") != "MISS" || prime.Body.String() != "body" {
					t.Fatalf("prime cache=%q body=%q", prime.Header().Get("X-Cache"), prime.Body.String())
				}
				expireTestEntry(t, handler, request)
				baseRaw := handler.cacheKey(request, nil)
				baseKey := handler.storageKey(baseRaw)
				if mode == "refresh" {
					handler.refresh(request, next, baseRaw, baseKey)
				} else {
					response := httptest.NewRecorder()
					if err := handler.ServeHTTP(response, request, next); err != nil {
						t.Fatal(err)
					}
					if response.Code != http.StatusOK || response.Header().Get("X-Cache") != "BYPASS" || response.Body.String() != "updated" {
						t.Fatalf("response status=%d cache=%q body=%q", response.Code, response.Header().Get("X-Cache"), response.Body.String())
					}
				}
				if origin.Load() != 2 {
					t.Fatalf("origin calls=%d, want 2", origin.Load())
				}
				assertNoCacheEntry(t, storage, baseKey, request)
				assertNoBodyObjects(t, dir)

				other := request.Clone(request.Context())
				other.Header.Set("Cookie", "session=other")
				followup := httptest.NewRecorder()
				if err := handler.ServeHTTP(followup, other, next); err != nil {
					t.Fatal(err)
				}
				if followup.Code != http.StatusServiceUnavailable || followup.Body.String() != "offline" || origin.Load() != 3 {
					t.Fatalf("followup status=%d body=%q origin calls=%d", followup.Code, followup.Body.String(), origin.Load())
				}
			})
		}
	}
}

func TestHotCacheHeaderOwnership(t *testing.T) {
	storage, dir := newTestCache(t)
	h := Handler{SiteID: "site", Path: dir, storage: storage, DefaultTTL: 300, XCache: true, Age: true}
	origin := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header()["X-Test"] = []string{"original", "second"}
		_, err := w.Write([]byte("body"))
		return err
	})
	get := func(start uint64) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", "http://example.test/asset", nil)
		r = r.WithContext(cacherange.WithContext(r.Context(), cacherange.Spec{Start: start, End: start + 1}))
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, r, origin); err != nil {
			t.Fatal(err)
		}
		return w
	}
	for range 2 {
		w := httptest.NewRecorder()
		if err := h.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/asset", nil), origin); err != nil {
			t.Fatal(err)
		}
	}
	for _, start := range []uint64{1, 10} {
		for range 2 {
			w := get(start)
			hdr := w.Header()
			if hdr.Get("X-Cache") != "HIT" || hdr.Get("Accept-Ranges") != "bytes" || strings.Join(hdr.Values("X-Test"), ",") != "original,second" || hdr.Get("Age") == "changed" {
				t.Fatalf("header contamination: %v", hdr)
			}
			if start == 1 && (w.Code != 206 || w.Body.String() != "od") || start == 10 && (w.Code != 416 || hdr.Get("Content-Length") != "0") {
				t.Fatalf("range %d: %d %v", start, w.Code, hdr)
			}
			for _, values := range hdr {
				for i := range values {
					values[i] = "changed"
				}
			}
		}
	}
}

func TestCacheResultHeadersIndependent(t *testing.T) {
	h := Handler{XCache: true, Age: true}
	for _, status := range []string{"HIT", "MISS", "STALE", "BYPASS"} {
		a, b := http.Header{}, http.Header{}
		h.setResultHeaders(a, status, "", 0)
		h.setResultHeaders(b, status, "", 0)
		a["X-Cache"][0] = "changed"
		if len(a["Age"]) > 0 {
			a["Age"][0] = "changed"
		}
		if b.Get("X-Cache") != status || b.Get("Age") == "changed" {
			t.Fatalf("%s shared header: %v", status, b)
		}
	}
}

func TestEventStreamBypassesCacheAndForwardsFlush(t *testing.T) {
	storage, dir := newTestCache(t)
	h := &Handler{SiteID: "events", storage: storage, Path: dir, DefaultTTL: 300, XCache: true}
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.test/events", nil)
	origin := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		if _, err := io.WriteString(w, "data: first\n\n"); err != nil {
			return err
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			return err
		}
		if !recorder.Flushed || recorder.Body.String() != "data: first\n\n" {
			t.Fatal("first event did not reach downstream on flush")
		}
		return nil
	})
	if err := h.ServeHTTP(recorder, req, origin); err != nil {
		t.Fatal(err)
	}
	if recorder.Header().Get("X-Cache") != "BYPASS" || !strings.Contains(recorder.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("headers=%v", recorder.Header())
	}
	assertNoCacheEntry(t, storage, h.storageKey(h.cacheKey(req, nil)), req)
	assertNoBodyObjects(t, dir)
}
