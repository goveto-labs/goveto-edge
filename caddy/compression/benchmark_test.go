package compression

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type discardWriter struct {
	header http.Header
	code   int
}

func (w *discardWriter) Header() http.Header         { return w.header }
func (w *discardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *discardWriter) WriteHeader(code int)        { w.code = code }

func BenchmarkCompressionHandler(b *testing.B) {
	body := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog. JSON payload key=value. "), 250) // ~17 KiB
	h := Handler{
		Extensions:         []string{"html", "json"},
		ExcludedExtensions: []string{"jpg", "gz"},
		MIMETypes:          []string{"application/json", "text/*"},
		MinimumLength:      16,
		MaximumLength:      1 << 20,
		ExcludedPaths:      []string{"/downloads"},
	}
	h.extensions = stringSet(h.Extensions)
	h.excludedExtensions = stringSet(h.ExcludedExtensions)
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(body)
		return err
	})
	for _, alg := range []string{"gzip", "zstd", "br", "deflate"} {
		b.Run(alg+"-16k", func(b *testing.B) {
			req := httptest.NewRequest(http.MethodGet, "http://example.test/index.html", nil)
			req.Header.Set("Accept-Encoding", alg)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				w := &discardWriter{header: make(http.Header, 8)}
				if err := h.ServeHTTP(w, req, next); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
