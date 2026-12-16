package govetocache

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"goveto-edge/caddy/simplefs"
	"goveto-edge/internal/cacherange"
	"goveto-edge/internal/policy"
)

type discardResponseWriter struct {
	header http.Header
	code   int
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardResponseWriter) WriteHeader(code int)        { w.code = code }

func BenchmarkCacheHandlerHotHit(b *testing.B) {
	for _, test := range []struct {
		name      string
		body      string
		rangeSpec *cacherange.Spec
	}{
		{name: "hot-1k", body: strings.Repeat("x", 1<<10)},
		{name: "hot-16k", body: strings.Repeat("x", 16<<10)},
		{name: "range-64k-of-1m", body: strings.Repeat("x", 1<<20), rangeSpec: &cacherange.Spec{Start: 0, End: (64 << 10) - 1}},
	} {
		b.Run(test.name, func(b *testing.B) {
			dir := b.TempDir()
			restore := simplefs.OverrideDiskUsageForTesting(dir, 1<<40, 0)
			defer restore()
			storage, err := simplefs.Acquire(simplefs.Config{Path: dir, MaxSizeBytes: 64 << 20}, zap.NewNop().Sugar())
			if err != nil {
				b.Fatal(err)
			}
			defer storage.Close()

			handler := &Handler{
				SiteID: "bench-site", Path: dir, storage: storage,
				KeyParts:   []string{policy.CacheKeyPartMethod, policy.CacheKeyPartScheme, policy.CacheKeyPartHost, policy.CacheKeyPartPath, policy.CacheKeyPartQuery},
				DefaultTTL: 300, XCache: true, Age: true,
			}
			origin := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("ETag", `"v1"`)
				w.Header().Set("Last-Modified", "Wed, 21 Oct 2025 07:28:00 GMT")
				w.WriteHeader(http.StatusOK)
				_, err := w.Write([]byte(test.body))
				return err
			})
			warmReq := httptest.NewRequest(http.MethodGet, "http://example.test/asset.bin", nil)
			warmReq.Host = "example.test"
			warmRec := httptest.NewRecorder()
			if err := handler.ServeHTTP(warmRec, warmReq, origin); err != nil {
				b.Fatal(err)
			}
			if warmRec.Header().Get("X-Cache") != "MISS" {
				b.Fatalf("warm X-Cache=%q", warmRec.Header().Get("X-Cache"))
			}

			req := httptest.NewRequest(http.MethodGet, "http://example.test/asset.bin", nil)
			req.Host = "example.test"
			if test.rangeSpec != nil {
				req = req.WithContext(cacherange.WithContext(req.Context(), *test.rangeSpec))
			}

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				w := &discardResponseWriter{header: make(http.Header, 8)}
				if err := handler.ServeHTTP(w, req, origin); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
