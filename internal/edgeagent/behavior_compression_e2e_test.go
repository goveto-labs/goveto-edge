package edgeagent

import (
	"bytes"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"

	"goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

func decompressBody(t *testing.T, encoding string, raw []byte) []byte {
	t.Helper()
	switch encoding {
	case "br":
		out, err := io.ReadAll(brotli.NewReader(bytes.NewReader(raw)))
		if err != nil {
			t.Fatalf("decode br: %v", err)
		}
		return out
	case "gzip":
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("decode gzip: %v", err)
		}
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read gzip: %v", err)
		}
		return out
	case "zstd":
		r, err := zstd.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("decode zstd: %v", err)
		}
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read zstd: %v", err)
		}
		return out
	case "deflate":
		r, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("decode deflate: %v", err)
		}
		defer r.Close()
		out, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read deflate: %v", err)
		}
		return out
	default:
		t.Fatalf("unexpected encoding %q", encoding)
		return nil
	}
}

func TestBehaviorCompressionAlgorithmsRecompressBoundsAndETag(t *testing.T) {
	payload := bytes.Repeat([]byte("goveto edge compression behavior test payload! "), 40) // ~1880 bytes
	largePayload := bytes.Repeat([]byte("L"), 8192)
	var preGzipped bytes.Buffer
	gz := gzip.NewWriter(&preGzipped)
	_, _ = gz.Write(payload)
	_ = gz.Close()

	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/small.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("tiny"))
		case "/large.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(largePayload)
		case "/no-transform.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Cache-Control", "public, no-transform")
			_, _ = w.Write(payload)
		case "/partial.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Range", "bytes 0-99/200")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[:100])
		case "/image.png":
			w.Header().Set("Content-Type", "text/plain") // Excluded by extension even if MIME is text/plain
			_, _ = w.Write(payload)
		case "/precompressed.json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"pre-v1-gzip"`)
			_, _ = w.Write(preGzipped.Bytes())
		case "/chunked.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			if r.Method != http.MethodHead {
				_, _ = w.Write(payload)
			}
		case "/etag.txt":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("ETag", `"v1"`)
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			_, _ = w.Write(payload)
		default:
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Accept-Ranges", "bytes")
			_, _ = w.Write(payload)
		}
	}))
	defer origin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)

	cp := policy.DefaultCompressionPolicy()
	cp.Enabled = true
	cp.MinimumLength = 64
	cp.MaximumLength = 4096
	cp.Recompress = true
	cp.ExcludedPaths = []string{"/raw"}

	site := SiteConfig{
		SiteID:      "site-comp-behavior",
		Version:     1,
		Domains:     []string{"comp.example.test"},
		Listener:    ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:     []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		Compression: toMap(t, cp),
	}
	// Load both policies together. A request immediately after a reload may
	// reach a retiring SO_REUSEPORT listener before its socket closes.
	const passthroughHost = "passthrough.example.test"
	passthrough := site
	passthrough.SiteID = "site-comp-passthrough"
	passthrough.Domains = []string{passthroughHost}
	cp.Recompress = false
	passthrough.Compression = toMap(t, cp)
	sites := map[string]SiteConfig{site.SiteID: site, passthrough.SiteID: passthrough}
	for id, config := range sites {
		if err := config.Validate(); err != nil {
			t.Fatalf("validate %s: %v", id, err)
		}
	}
	if err := manager.load(sites); err != nil {
		t.Fatalf("load compression sites: %v", err)
	}

	t.Run("negotiate_br_gzip_zstd_deflate_qvalue_and_identity", func(t *testing.T) {
		cases := []struct {
			accept string
			want   string
		}{
			{"deflate, zstd, gzip, br", "br"},
			{"gzip, zstd", "gzip"},
			{"zstd, deflate", "zstd"},
			{"deflate", "deflate"},
			{"br;q=0.2, gzip;q=0.9", "gzip"},
			{"identity", ""},
			{"", ""},
		}
		for _, tc := range cases {
			hdr := http.Header{}
			if tc.accept != "" {
				hdr.Set("Accept-Encoding", tc.accept)
			}
			resp := requestEdgeRaw(t, port, "comp.example.test", http.MethodGet, "/doc.txt", hdr, nil)
			if resp.status != http.StatusOK {
				t.Fatalf("accept=%q status=%d", tc.accept, resp.status)
			}
			gotEnc := resp.header.Get("Content-Encoding")
			if gotEnc != tc.want {
				t.Fatalf("accept=%q Content-Encoding=%q want %q", tc.accept, gotEnc, tc.want)
			}
			if tc.want == "" {
				if !bytes.Equal(resp.body, payload) {
					t.Fatalf("accept=%q uncompressed body mismatch", tc.accept)
				}
			} else {
				if !strings.Contains(strings.ToLower(resp.header.Get("Vary")), "accept-encoding") {
					t.Fatalf("accept=%q missing Vary: Accept-Encoding: %v", tc.accept, resp.header.Values("Vary"))
				}
				if resp.header.Get("Accept-Ranges") != "" {
					t.Fatalf("accept=%q should strip Accept-Ranges on compressed response", tc.accept)
				}
				decoded := decompressBody(t, gotEnc, resp.body)
				if !bytes.Equal(decoded, payload) {
					t.Fatalf("accept=%q decoded body mismatch", tc.accept)
				}
			}
		}
	})

	t.Run("length_bounds_exclusions_no_transform_and_partial_skip", func(t *testing.T) {
		for _, path := range []string{"/small.txt", "/large.txt", "/no-transform.txt", "/partial.txt", "/image.png", "/raw/file.txt"} {
			resp := requestEdgeRaw(t, port, "comp.example.test", http.MethodGet, path, http.Header{"Accept-Encoding": {"br"}}, nil)
			if enc := resp.header.Get("Content-Encoding"); enc != "" {
				t.Fatalf("path=%s should not be compressed, got Content-Encoding=%q", path, enc)
			}
			if path == "/large.txt" && !bytes.Equal(resp.body, largePayload) {
				t.Fatalf("/large.txt passthrough body len=%d want %d", len(resp.body), len(largePayload))
			}
		}
	})

	t.Run("head_without_origin_length", func(t *testing.T) {
		resp := requestEdgeRaw(t, port, "comp.example.test", http.MethodHead, "/chunked.txt", http.Header{"Accept-Encoding": {"gzip"}}, nil)
		if resp.status != http.StatusOK || resp.header.Get("Content-Length") != "" || len(resp.body) != 0 {
			t.Fatalf("HEAD status=%d length=%q body bytes=%d", resp.status, resp.header.Get("Content-Length"), len(resp.body))
		}
	})

	t.Run("etag_suffix_and_if_none_match_304_roundtrip", func(t *testing.T) {
		r1 := requestEdgeRaw(t, port, "comp.example.test", http.MethodGet, "/etag.txt", http.Header{"Accept-Encoding": {"br"}}, nil)
		if r1.status != http.StatusOK || r1.header.Get("Content-Encoding") != "br" || r1.header.Get("ETag") != `"v1-br"` {
			t.Fatalf("r1 status=%d enc=%q etag=%q", r1.status, r1.header.Get("Content-Encoding"), r1.header.Get("ETag"))
		}
		r2 := requestEdgeRaw(t, port, "comp.example.test", http.MethodGet, "/etag.txt", http.Header{
			"Accept-Encoding": {"br"},
			"If-None-Match":   {r1.header.Get("ETag")},
		}, nil)
		if r2.status != http.StatusNotModified {
			t.Fatalf("conditional request with suffixed ETag got status=%d want 304", r2.status)
		}
		if r2.header.Get("ETag") != r1.header.Get("ETag") || r2.header.Get("Vary") != r1.header.Get("Vary") {
			t.Fatalf("inconsistent 304 validator: 200=%v 304=%v", r1.header, r2.header)
		}
	})

	t.Run("recompress_enabled_vs_disabled", func(t *testing.T) {
		// Recompress=true: origin gzip -> recompressed to br
		r1 := requestEdgeRaw(t, port, "comp.example.test", http.MethodGet, "/precompressed.json", http.Header{"Accept-Encoding": {"br"}}, nil)
		if r1.status != 200 || r1.header.Get("Content-Encoding") != "br" || r1.header.Get("ETag") != `"pre-v1-br"` {
			t.Fatalf("recompress enabled: status=%d enc=%q etag=%q", r1.status, r1.header.Get("Content-Encoding"), r1.header.Get("ETag"))
		}
		if !bytes.Equal(decompressBody(t, "br", r1.body), payload) {
			t.Fatal("recompressed br body mismatch")
		}

		// Recompress=false: origin gzip passed through untouched
		r2 := requestEdgeRaw(t, port, passthroughHost, http.MethodGet, "/precompressed.json", http.Header{"Accept-Encoding": {"br"}}, nil)
		if r2.status != 200 || r2.header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("recompress disabled: status=%d enc=%q want gzip", r2.status, r2.header.Get("Content-Encoding"))
		}
		if !bytes.Equal(r2.body, preGzipped.Bytes()) {
			t.Fatal("passthrough changed the original gzip stream")
		}
	})
}
