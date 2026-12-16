package compression

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

type responseHandler struct {
	status int
	header http.Header
	body   []byte
	flush  bool
}

func (h responseHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) error {
	for key, values := range h.header {
		w.Header()[key] = append([]string(nil), values...)
	}
	if h.status != 0 {
		w.WriteHeader(h.status)
	}
	if len(h.body) > 0 {
		_, _ = w.Write(h.body)
	}
	if h.flush {
		http.NewResponseController(w).Flush()
	}
	return nil
}

func testHandler() Handler {
	h := Handler{
		Extensions:         []string{"html", "json"},
		ExcludedExtensions: []string{"jpg", "gz"},
		MIMETypes:          []string{"application/json", "text/*"},
		MinimumLength:      16,
		MaximumLength:      1024,
		ExcludedPaths:      []string{"/downloads", "/api/export"},
	}
	h.extensions = stringSet(h.Extensions)
	h.excludedExtensions = stringSet(h.ExcludedExtensions)
	return h
}

func serveResponse(t *testing.T, handler Handler, requestPath, acceptEncoding string, response responseHandler) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://example.test"+requestPath, nil)
	request.Header.Set("Accept-Encoding", acceptEncoding)
	if err := handler.ServeHTTP(recorder, request, caddyhttp.Handler(response)); err != nil {
		t.Fatal(err)
	}
	return recorder
}

func TestHandlerUsesConfiguredAlgorithmPriority(t *testing.T) {
	body := bytes.Repeat([]byte("compressible response "), 12)
	response := responseHandler{header: http.Header{"Content-Type": {"text/plain"}}, body: body}

	for _, test := range []struct {
		accept string
		want   string
	}{
		{"gzip, deflate, zstd, br", "br"},
		{"gzip, zstd", "gzip"},
		{"zstd, deflate", "zstd"},
		{"deflate", "deflate"},
		{"br;q=0.5, gzip;q=1", "gzip"},
	} {
		recorder := serveResponse(t, testHandler(), "/index.html", test.accept, response)
		if got := recorder.Header().Get("Content-Encoding"); got != test.want {
			t.Fatalf("Accept-Encoding %q: got %q want %q", test.accept, got, test.want)
		}
		decoded, err := decodeBody(test.want, recorder.Body.Bytes(), int64(len(body)))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(decoded, body) {
			t.Fatalf("Accept-Encoding %q: decoded body mismatch", test.accept)
		}
		if got := recorder.Header().Get("Vary"); got != "Accept-Encoding" {
			t.Fatalf("Vary=%q", got)
		}
	}
}

func TestHandlerMatchesExtensionOrMIMEAndHonorsExclusions(t *testing.T) {
	body := bytes.Repeat([]byte("response payload "), 8)
	tests := []struct {
		name        string
		path        string
		contentType string
		compressed  bool
	}{
		{"extension", "/assets/app.json", "application/octet-stream", true},
		{"MIME wildcard", "/resource", "text/css; charset=utf-8", true},
		{"excluded extension wins", "/photo.jpg", "text/plain", false},
		{"excluded exact path", "/api/export", "text/plain", false},
		{"excluded child path", "/downloads/archive.html", "text/html", false},
		{"path prefix boundary", "/downloads-v2/index.html", "text/html", true},
		{"no matcher", "/video.bin", "application/octet-stream", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			recorder := serveResponse(t, testHandler(), test.path, "gzip", responseHandler{
				header: http.Header{"Content-Type": {test.contentType}},
				body:   body,
			})
			if got := recorder.Header().Get("Content-Encoding") != ""; got != test.compressed {
				t.Fatalf("compressed=%t want %t", got, test.compressed)
			}
		})
	}
}

func TestHandlerHonorsLengthNoTransformAndStreaming(t *testing.T) {
	handler := testHandler()
	for _, test := range []struct {
		name       string
		body       []byte
		header     http.Header
		flush      bool
		compressed bool
	}{
		{"below minimum", []byte("short"), http.Header{"Content-Type": {"text/plain"}}, false, false},
		{"above maximum", bytes.Repeat([]byte("x"), 1025), http.Header{"Content-Type": {"text/plain"}}, false, false},
		{"no transform", bytes.Repeat([]byte("x"), 32), http.Header{"Content-Type": {"text/plain"}, "Cache-Control": {"public, no-transform"}}, false, false},
		{"stream flush", bytes.Repeat([]byte("x"), 32), http.Header{"Content-Type": {"text/event-stream"}}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorder := serveResponse(t, handler, "/index.html", "br", responseHandler{
				header: test.header,
				body:   test.body,
				flush:  test.flush,
			})
			if got := recorder.Header().Get("Content-Encoding") != ""; got != test.compressed {
				t.Fatalf("compressed=%t want %t", got, test.compressed)
			}
			if !test.compressed && !bytes.Equal(recorder.Body.Bytes(), test.body) {
				t.Fatal("uncompressed body changed")
			}
		})
	}
}

func TestHandlerRecompressesSupportedOriginEncoding(t *testing.T) {
	body := bytes.Repeat([]byte("origin compressed payload "), 12)
	gzipped, err := encodeBody("gzip", body)
	if err != nil {
		t.Fatal(err)
	}
	response := responseHandler{
		header: http.Header{
			"Content-Type":     {"text/plain"},
			"Content-Encoding": {"gzip"},
		},
		body: gzipped,
	}

	disabled := testHandler()
	recorder := serveResponse(t, disabled, "/index.html", "br, gzip", response)
	if got := recorder.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("recompression disabled: Content-Encoding=%q", got)
	}
	if !bytes.Equal(recorder.Body.Bytes(), gzipped) {
		t.Fatal("recompression disabled: origin body changed")
	}

	enabled := testHandler()
	enabled.Recompress = true
	enabled.MinimumLength = int64(len(gzipped) + 1)
	recorder = serveResponse(t, enabled, "/index.html", "br, gzip", response)
	if got := recorder.Header().Get("Content-Encoding"); got != "br" {
		t.Fatalf("recompression enabled: Content-Encoding=%q", got)
	}
	decoded, err := decodeBody("br", recorder.Body.Bytes(), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, body) {
		t.Fatal("recompressed body mismatch")
	}
}

func TestHandlerSkipsUnsupportedOrUnacceptedEncodings(t *testing.T) {
	body := bytes.Repeat([]byte("payload "), 8)
	response := responseHandler{header: http.Header{"Content-Type": {"text/plain"}}, body: body}
	for _, accept := range []string{"", "identity", "br;q=0, gzip;q=0", "compress"} {
		recorder := serveResponse(t, testHandler(), "/index.html", accept, response)
		if got := recorder.Header().Get("Content-Encoding"); got != "" {
			t.Fatalf("Accept-Encoding %q: Content-Encoding=%q", accept, got)
		}
		if !bytes.Equal(recorder.Body.Bytes(), body) {
			t.Fatalf("Accept-Encoding %q: body changed", accept)
		}
	}
}

func TestCompressionPoolIsolation(t *testing.T) {
	for _, algorithm := range []string{"br", "gzip", "zstd", "deflate"} {
		t.Run(algorithm, func(t *testing.T) {
			t.Parallel()
			h := testHandler()
			for i := range 12 {
				// Alternate passthrough and compressed responses with distinct contents.
				large := bytes.Repeat([]byte{byte(i + 1)}, int(h.MaximumLength)+1)
				plain := serveResponse(t, h, "/file.html", algorithm, responseHandler{status: http.StatusCreated, body: large})
				if plain.Code != http.StatusCreated || plain.Header().Get("Content-Encoding") != "" || !bytes.Equal(plain.Body.Bytes(), large) {
					t.Fatalf("passthrough response %d: status %d, length %d", i, plain.Code, plain.Body.Len())
				}
				body := bytes.Repeat([]byte{byte('a' + i)}, 80+i)
				rec := serveResponse(t, h, "/file.html", algorithm, responseHandler{body: body})
				if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != algorithm {
					t.Fatalf("response %d: status %d, headers %v", i, rec.Code, rec.Header())
				}
				decoded, err := decodeBody(algorithm, rec.Body.Bytes(), h.MaximumLength)
				if err != nil || !bytes.Equal(decoded, body) {
					t.Fatalf("response %d: decoded length %d, error %v", i, len(decoded), err)
				}
			}
		})
	}
}

func TestHandlerPassesThroughBeforeFinish(t *testing.T) {
	for _, tc := range []struct {
		name, path, contentType string
		implicit                bool
	}{
		{"event stream with wildcard and extension", "/stream.json", "Text/Event-Stream; charset=utf-8", false},
		{"implicit event stream", "/events", "text/event-stream", true},
		{"unmatched media type", "/file", "application/octet-stream", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := testHandler()
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			const chunk = "data: first event\n\n"
			err := h.ServeHTTP(recorder, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
				w.Header().Set("Content-Type", tc.contentType)
				if !tc.implicit {
					w.WriteHeader(http.StatusAccepted)
					if recorder.Code != http.StatusAccepted {
						t.Fatal("response headers buffered")
					}
				}
				if _, err := w.Write([]byte(chunk)); err != nil {
					return err
				}
				if recorder.Body.String() != chunk {
					t.Fatal("first chunk buffered before explicit flush")
				}
				if err := http.NewResponseController(w).Flush(); err != nil {
					return err
				}
				if !recorder.Flushed {
					t.Fatal("downstream flush missing")
				}
				_, err := w.Write([]byte(chunk))
				return err
			}))
			if err != nil {
				t.Fatal(err)
			}
			if recorder.Body.String() != chunk+chunk || recorder.Header().Get("Content-Encoding") != "" {
				t.Fatal("stream changed at finish")
			}
		})
	}
}

func TestHeadPreservesOriginLength(t *testing.T) {
	for _, length := range []string{"", "0", "1234"} {
		req := httptest.NewRequest(http.MethodHead, "/asset.txt", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		header := http.Header{"Content-Type": {"text/plain"}}
		if length != "" {
			header.Set("Content-Length", length)
		}
		if err := testHandler().ServeHTTP(rec, req, responseHandler{header: header, status: http.StatusOK}); err != nil {
			t.Fatal(err)
		}
		if got := rec.Result().Header.Get("Content-Length"); got != length || rec.Body.Len() != 0 {
			t.Fatalf("HEAD length=%q want %q body=%d", got, length, rec.Body.Len())
		}
	}
}

func TestNotModifiedRestoresOnlyTranslatedETags(t *testing.T) {
	for _, tc := range []struct {
		name, client, upstream, origin, want string
	}{
		{"strong", `"v1-gzip"`, `"v1"`, `"v1"`, `"v1-gzip"`},
		{"list", `"a,b-gzip", "v1-gzip", W/"weak-gzip"`, `"a,b", "v1", W/"weak-gzip"`, `"a,b"`, `"a,b-gzip"`},
		{"weak", `W/"v1-gzip"`, `W/"v1-gzip"`, `W/"v1-gzip"`, `W/"v1-gzip"`},
		{"identity", `"v1"`, `"v1"`, `"v1"`, `"v1"`},
		{"other encoding", `"v1-br"`, `"v1-br"`, `"v1-br"`, `"v1-br"`},
		{"wildcard", "*", "*", `"v1"`, `"v1"`},
		{"already encoded", `"v1-gzip"`, `"v1"`, `"v1-gzip"`, `"v1-gzip"`},
		{"missing", `"v1-gzip"`, `"v1"`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/asset", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			req.Header.Set("If-None-Match", tc.client)
			rec := httptest.NewRecorder()
			err := testHandler().ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				if got := r.Header.Get("If-None-Match"); got != tc.upstream {
					t.Fatalf("upstream got %q want %q", got, tc.upstream)
				}
				if tc.origin != "" {
					w.Header().Set("ETag", tc.origin)
				}
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Content-Length", "512")
				w.WriteHeader(http.StatusNotModified)
				return http.NewResponseController(w).Flush()
			}))
			if err != nil {
				t.Fatal(err)
			}
			res := rec.Result()
			if res.StatusCode != 304 || res.Header.Get("ETag") != tc.want || rec.Body.Len() != 0 {
				t.Fatalf("got %d %v body=%d", res.StatusCode, res.Header, rec.Body.Len())
			}
			if tc.want != tc.origin {
				if res.Header.Get("Content-Length") != "" || strings.Join(res.Header.Values("Vary"), ",") != "Origin,Accept-Encoding" {
					t.Fatalf("variant metadata: %v", res.Header)
				}
			} else if res.Header.Get("Content-Length") != "512" || len(res.Header.Values("Vary")) != 1 {
				t.Fatalf("unexpected header changes: %v", res.Header)
			}
		})
	}
}
