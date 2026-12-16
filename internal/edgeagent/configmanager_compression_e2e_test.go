package edgeagent

import (
	"bytes"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	compressionpolicy "goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

func TestAgentCompressionEndToEnd(t *testing.T) {
	ensureAgentLogSink(t)
	body := bytes.Repeat([]byte("edge compression response "), 32)
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(body)
	}))
	defer origin.Close()

	port := freePort(t)
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(freePort(t)))
	t.Cleanup(func() { _ = manager.Stop() })

	policy := compressionpolicy.DefaultCompressionPolicy()
	policy.Enabled = true
	policy.MinimumLength = 16
	policy.MaximumLength = 1 << 20
	policy.ExcludedPaths = []string{"/skip"}
	config := SiteConfig{
		SiteID:      "site-compression",
		Version:     1,
		Domains:     []string{"compression.example.test"},
		Listener:    ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:     []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		Compression: toMap(t, policy),
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply site: %v", err)
	}

	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/index.html", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = config.Domains[0]
	request.Header.Set("Accept-Encoding", "gzip, br")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if got := response.Header.Get("Content-Encoding"); got != "br" {
		t.Fatalf("Content-Encoding=%q", got)
	}
	decoded, err := io.ReadAll(brotli.NewReader(response.Body))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, body) {
		t.Fatal("decoded response did not match origin")
	}

	skipped, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/skip/file.html", nil)
	if err != nil {
		t.Fatal(err)
	}
	skipped.Host = config.Domains[0]
	skipped.Header.Set("Accept-Encoding", "br")
	skippedResponse, err := client.Do(skipped)
	if err != nil {
		t.Fatal(err)
	}
	defer skippedResponse.Body.Close()
	if got := skippedResponse.Header.Get("Content-Encoding"); got != "" {
		t.Fatalf("excluded path Content-Encoding=%q", got)
	}
	skippedBody, err := io.ReadAll(skippedResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(skippedBody, body) {
		t.Fatal("excluded path response changed")
	}
}

func TestAgentCompressionStreamsEvents(t *testing.T) {
	for _, cache := range []bool{false, true} {
		t.Run("cache="+strconv.FormatBool(cache), func(t *testing.T) {
			const first = "data: event-1\n\n"
			const second = "data: event-2\n\n"
			// The origin cannot finish until the client receives the first event.
			resume := make(chan struct{})
			origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				_, _ = io.WriteString(w, first)
				w.(http.Flusher).Flush()
				select {
				case <-resume:
					_, _ = io.WriteString(w, second)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(origin.Close)
			port := freePort(t)
			manager, _ := newBehaviorManager(t, port)
			cp := compressionpolicy.DefaultCompressionPolicy()
			cp.Enabled = true
			cp.MIMETypes = []string{"application/json"}
			site := SiteConfig{SiteID: "events", Version: 1, Domains: []string{"events.example.test"},
				Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
				Origins:  []OriginConfig{{Protocol: "http", Address: origin.Listener.Addr().String()}}, Compression: toMap(t, cp)}
			if cache {
				site.Cache = toMap(t, cachePolicyWithCatchAllRule())
			}
			if err := manager.ApplySite(site); err != nil {
				t.Fatal(err)
			}
			release := sync.OnceFunc(func() { close(resume) })
			defer release()
			client := http.Client{Timeout: 3 * time.Second}
			req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = site.Domains[0]
			req.Header.Set("Accept-Encoding", "gzip")
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "" {
				t.Fatalf("status=%d headers=%v", res.StatusCode, res.Header)
			}
			buf := make([]byte, len(first))
			if _, err := io.ReadFull(res.Body, buf); err != nil || string(buf) != first {
				t.Fatalf("first event %q: %v", buf, err)
			}
			release()
			tail, err := io.ReadAll(res.Body)
			if err != nil || string(tail) != second {
				t.Fatalf("second event %q: %v", tail, err)
			}
		})
	}
}
