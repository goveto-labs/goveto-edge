package edgeagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/shirou/gopsutil/v4/process"

	_ "goveto-edge/caddy/cachematch"
	_ "goveto-edge/caddy/govetocache"
	cachefs "goveto-edge/caddy/simplefs"
	_ "goveto-edge/caddy/waf"
	"goveto-edge/internal/edgeprotocol"
	cachepolicy "goveto-edge/internal/policy"
)

type originCounters struct {
	mu     sync.Mutex
	values map[string]int
}

func (c *originCounters) increment(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.values[key]++
	return c.values[key]
}

func (c *originCounters) count(key string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.values[key]
}

func TestAgentCacheEndToEnd(t *testing.T) {
	ensureAgentLogSink(t)
	counters := &originCounters{values: map[string]int{}}
	var staleOriginFailure atomic.Bool
	var swrOriginDelay atomic.Bool
	var noCacheConditional atomic.Int32
	video := bytes.Repeat([]byte("0123456789abcdef"), 128<<10)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path + " " + r.Header.Get("X-Variant")
		count := counters.increment(key)
		switch r.URL.Path {
		case "/coalesced":
			time.Sleep(150 * time.Millisecond)
		case "/upstream-aged":
			w.Header().Set("Age", "3600")
			w.Header().Set("Date", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
			w.Header().Set("Cache-Control", "public, max-age=86400")
		case "/tagged":
			w.Header().Set("Surrogate-Key", "group-a")
		case "/no-store":
			w.Header().Set("Cache-Control", "no-store")
		case "/private":
			w.Header().Set("Cache-Control", "private, max-age=120")
		case "/no-cache", "/must-revalidate":
			w.Header().Set("ETag", `"v1"`)
			if r.URL.Path == "/no-cache" {
				w.Header().Set("Cache-Control", "public, max-age=120, no-cache")
			} else {
				w.Header().Set("Cache-Control", "public, max-age=1, must-revalidate")
			}
			if r.Header.Get("If-None-Match") == `"v1"` {
				if r.URL.Path == "/no-cache" {
					noCacheConditional.Add(1)
				}
				w.WriteHeader(http.StatusNotModified)
				return
			}
		case "/conditional-cacheable":
			w.Header().Set("Cache-Control", "public, max-age=120")
			w.Header().Set("ETag", `"conditional-v1"`)
			if r.Header.Get("If-None-Match") == `"conditional-v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		case "/cookie":
			w.Header().Set("Cache-Control", "public, max-age=120")
			w.Header().Set("Set-Cookie", "session=secret; Path=/")
		case "/status/404":
			w.WriteHeader(http.StatusNotFound)
		case "/stale", "/stale-500", "/stale-503", "/stale-504", "/stale-non-error", "/stale-interrupted":
			if staleOriginFailure.Load() {
				switch r.URL.Path {
				case "/stale-500":
					w.WriteHeader(http.StatusInternalServerError)
				case "/stale-503":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "/stale-504":
					w.WriteHeader(http.StatusGatewayTimeout)
				case "/stale-non-error":
					w.WriteHeader(http.StatusNotFound)
				case "/stale-interrupted":
					connection, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 20\r\nCache-Control: public, max-age=1\r\n\r\nbad"))
						_ = connection.Close()
					}
					return
				default:
					w.WriteHeader(http.StatusBadGateway)
				}
			}
		case "/swr":
			w.Header().Set("Cache-Control", "public, max-age=1, stale-while-revalidate=300")
			if swrOriginDelay.Load() {
				time.Sleep(300 * time.Millisecond)
			}
		case "/spoof-internal":
			w.Header().Set("X-Goveto-Origin-Content-Length", "999")
			w.Header().Set("X-Goveto-Origin-Method", http.MethodPost)
		case "/video":
			http.ServeContent(w, r, "video.mp4", time.Unix(1, 0), bytes.NewReader(video))
			return
		case "/interrupted":
			if count == 1 {
				hijacker, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
					return
				}
				connection, _, err := hijacker.Hijack()
				if err != nil {
					return
				}
				_, _ = connection.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 20\r\nCache-Control: public, max-age=120\r\n\r\nbad"))
				_ = connection.Close()
				return
			}
		}
		_, _ = fmt.Fprintf(w, "%s:%d:%s", r.URL.Path, count, r.Header.Get("X-Variant"))
	}))
	defer origin.Close()

	port := freePort(t)
	cacheDirectory := filepath.Join(t.TempDir(), "cache")
	t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDirectory, 1<<40, 0))
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(port))
	manager.nodeConfig = NodeConfig{
		CacheDirectory:      cacheDirectory,
		MaxSizeBytes:        64 << 20,
		MaxDiskUsagePercent: 90,
	}
	config := SiteConfig{
		SiteID:   "cache-site",
		Version:  1,
		Domains:  []string{"cache.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
	}
	cache := cachePolicyWithCatchAllRule()
	cache.Rules[0].TTL.DefaultSeconds = 120
	cache.CacheKey.Headers = []string{"X-Variant"}
	config.Cache = toMap(t, cache)
	if err := manager.ApplySite(config); err != nil {
		t.Fatalf("apply cache site: %v", err)
	}
	defer manager.Stop()

	reloadSite := func(t *testing.T, site SiteConfig) {
		t.Helper()
		if err := manager.ApplySite(site); err != nil {
			t.Fatal(err)
		}
		// Caddy starts shutting down the old server asynchronously. With
		// SO_REUSEPORT even a fresh connection can reach the retiring listener.
		addr := ":" + strconv.Itoa(site.Listener.HTTPPort)
		deadline := time.Now().Add(2 * time.Second)
		for {
			time.Sleep(time.Millisecond)
			refs := caddy.ListenerUsage("tcp", addr)
			if refs == 1 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("after reload, tcp/%s has %d listener references, want 1", addr, refs)
			}
		}
	}

	t.Run("hit miss vary status and bypass semantics", func(t *testing.T) {
		first := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.css", nil)
		second := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.css", nil)
		if first.body != second.body || counters.count("GET /asset.css ") != 1 {
			t.Fatalf("GET was not cached: first=%q second=%q count=%d stats=%#v", first.body, second.body, counters.count("GET /asset.css "), cachefs.Stats(manager.nodeConfig.CacheDirectory))
		}
		if first.header.Get("X-Cache") != "MISS" || second.header.Get("X-Cache") != "HIT" {
			t.Fatalf("unexpected cache headers: first=%q second=%q", first.header.Get("X-Cache"), second.header.Get("X-Cache"))
		}

		agedFirst := requestEdge(t, port, config.Domains[0], http.MethodGet, "/upstream-aged", nil)
		agedSecond := requestEdge(t, port, config.Domains[0], http.MethodGet, "/upstream-aged", nil)
		if agedFirst.header.Get("X-Cache") != "MISS" || agedSecond.header.Get("X-Cache") != "HIT" ||
			counters.count("GET /upstream-aged ") != 1 {
			t.Fatalf("upstream Age poisoned edge freshness: first=%q second=%q status=%q origins=%d",
				agedFirst.header.Get("X-Cache"), agedSecond.header.Get("X-Cache"),
				agedSecond.header.Get("Cache-Status"), counters.count("GET /upstream-aged "))
		}

		requestEdge(t, port, config.Domains[0], http.MethodHead, "/head-first", nil)
		getAfterHead := requestEdge(t, port, config.Domains[0], http.MethodGet, "/head-first", nil)
		getAfterHeadHit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/head-first", nil)
		if getAfterHead.body == "" || getAfterHead.body != getAfterHeadHit.body || counters.count("GET /head-first ") != 1 {
			t.Fatalf("method key did not isolate HEAD from GET: first=%q hit=%q counters=%#v", getAfterHead.body, getAfterHeadHit.body, counters.values)
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/vary", http.Header{"X-Variant": {"a"}})
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/vary", http.Header{"X-Variant": {"b"}})
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/vary", http.Header{"X-Variant": {"a"}})
		if counters.count("GET /vary a") != 1 || counters.count("GET /vary b") != 1 {
			t.Fatalf("vary header cache key failed: %#v", counters.values)
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/status/404", nil)
		response404 := requestEdge(t, port, config.Domains[0], http.MethodGet, "/status/404", nil)
		if response404.status != http.StatusNotFound || counters.count("GET /status/404 ") != 1 {
			t.Fatalf("configured 404 TTL was not cached: status=%d count=%d", response404.status, counters.count("GET /status/404 "))
		}

		requestEdge(t, port, config.Domains[0], http.MethodPost, "/post", nil)
		requestEdge(t, port, config.Domains[0], http.MethodPost, "/post", nil)
		if counters.count("POST /post ") != 2 {
			t.Fatalf("POST should bypass cache, count=%d", counters.count("POST /post "))
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/no-store", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/no-store", nil)
		if counters.count("GET /no-store ") != 2 {
			t.Fatalf("Cache-Control no-store response was cached")
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/request-no-store", http.Header{"Cache-Control": {"no-store"}})
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/request-no-store", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/request-no-store", nil)
		if counters.count("GET /request-no-store ") != 2 {
			t.Fatal("request Cache-Control no-store response changed shared storage")
		}

		requestNoCache := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.css", http.Header{"Cache-Control": {"no-cache"}})
		if requestNoCache.body != second.body || requestNoCache.header.Get("X-Cache") != "HIT" || counters.count("GET /asset.css ") != 1 {
			t.Fatal("unconfigured request Cache-Control no-cache controlled cache reuse")
		}

		pragma := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.css", http.Header{"Pragma": {"no-cache"}})
		if pragma.body != second.body || pragma.header.Get("X-Cache") != "HIT" || counters.count("GET /asset.css ") != 1 {
			t.Fatal("unconfigured legacy Pragma no-cache controlled cache reuse")
		}

		spoofed := requestEdge(t, port, config.Domains[0], http.MethodPost, "/spoof-internal", nil)
		if spoofed.header.Get("X-Goveto-Origin-Content-Length") != "" || spoofed.header.Get("X-Goveto-Origin-Method") != "" {
			t.Fatalf("internal validation headers leaked on bypass response: %v", spoofed.header)
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/cookie", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/cookie", nil)
		if counters.count("GET /cookie ") != 2 {
			t.Fatalf("Set-Cookie response was cached")
		}

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/authorized", http.Header{"Authorization": {"Bearer secret"}})
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/authorized", http.Header{"Authorization": {"Bearer secret"}})
		if counters.count("GET /authorized ") != 2 {
			t.Fatalf("authorized request was cached")
		}

		for _, path := range []string{"/private"} {
			requestEdge(t, port, config.Domains[0], http.MethodGet, path, nil)
			requestEdge(t, port, config.Domains[0], http.MethodGet, path, nil)
			if counters.count("GET "+path+" ") != 2 {
				t.Fatalf("%s response was cached", path)
			}
		}

		noCacheFirst := requestEdge(t, port, config.Domains[0], http.MethodGet, "/no-cache", nil)
		noCache := requestEdge(t, port, config.Domains[0], http.MethodGet, "/no-cache", nil)
		if counters.count("GET /no-cache ") != 2 || noCacheConditional.Load() != 0 ||
			noCache.status != http.StatusOK || noCache.body == noCacheFirst.body {
			t.Fatalf("no-cache response was reused: status=%d count=%d conditional=%d body=%q", noCache.status, counters.count("GET /no-cache "), noCacheConditional.Load(), noCache.body)
		}

		conditional := requestEdge(t, port, config.Domains[0], http.MethodGet, "/conditional-cacheable", http.Header{
			"If-None-Match": {`"conditional-v1"`},
		})
		unconditional := requestEdge(t, port, config.Domains[0], http.MethodGet, "/conditional-cacheable", nil)
		unconditionalHit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/conditional-cacheable", nil)
		if conditional.status != http.StatusNotModified || unconditional.status != http.StatusOK ||
			unconditional.body == "" || unconditionalHit.status != http.StatusOK ||
			unconditionalHit.body != unconditional.body || unconditionalHit.header.Get("X-Cache") != "HIT" ||
			counters.count("GET /conditional-cacheable ") != 2 {
			t.Fatalf("conditional 304 poisoned shared cache: conditional=%d first=%d hit=%d body=%q hit_body=%q x-cache=%q origins=%d",
				conditional.status, unconditional.status, unconditionalHit.status, unconditional.body,
				unconditionalHit.body, unconditionalHit.header.Get("X-Cache"), counters.count("GET /conditional-cacheable "))
		}

		mustFirst := requestEdge(t, port, config.Domains[0], http.MethodGet, "/must-revalidate", nil)
		mustFresh := requestEdge(t, port, config.Domains[0], http.MethodGet, "/must-revalidate", nil)
		if counters.count("GET /must-revalidate ") != 2 || mustFresh.status != http.StatusOK ||
			mustFresh.body == mustFirst.body {
			t.Fatal("must-revalidate response was reused")
		}
		time.Sleep(2100 * time.Millisecond)
		mustStale := requestEdge(t, port, config.Domains[0], http.MethodGet, "/must-revalidate", nil)
		if counters.count("GET /must-revalidate ") != 3 || mustStale.status != http.StatusOK ||
			mustStale.body == mustFresh.body {
			t.Fatalf("must-revalidate response was reused after expiry: status=%d count=%d body=%q", mustStale.status, counters.count("GET /must-revalidate "), mustStale.body)
		}
	})

	t.Run("cold requests are coalesced", func(t *testing.T) {
		const parallel = 24
		start := make(chan struct{})
		errors := make(chan error, parallel)
		var wait sync.WaitGroup
		for range parallel {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/coalesced", nil)
				if err != nil {
					errors <- err
					return
				}
				request.Host = config.Domains[0]
				response, err := edgeTestClient.Do(request)
				if err == nil {
					_, err = io.Copy(io.Discard, response.Body)
					_ = response.Body.Close()
				}
				if err != nil {
					errors <- err
				}
			}()
		}
		close(start)
		wait.Wait()
		close(errors)
		for err := range errors {
			t.Fatal(err)
		}
		if count := counters.count("GET /coalesced "); count != 1 {
			t.Fatalf("coalesced origin requests = %d, want 1", count)
		}
	})

	t.Run("range large objects and interrupted upstream", func(t *testing.T) {
		headers := http.Header{"Range": {"bytes=100-199"}}
		first := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", headers)
		second := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", headers)
		if first.status != http.StatusPartialContent || first.body != string(video[100:200]) || second.body != first.body {
			t.Fatalf("range response mismatch: first=%d/%d second=%d", first.status, len(first.body), len(second.body))
		}
		if first.header.Get("Content-Range") != "bytes 100-199/2097152" || counters.count("GET /video ") != 1 {
			t.Fatalf("range cache mismatch: content-range=%q origins=%d", first.header.Get("Content-Range"), counters.count("GET /video "))
		}
		other := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", http.Header{"Range": {"bytes=300-399"}})
		if other.body != string(video[300:400]) || counters.count("GET /video ") != 1 {
			t.Fatal("distinct byte ranges did not share the complete cached object")
		}

		beforeOpen := counters.count("GET /video ")
		for range 2 {
			open := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", http.Header{"Range": {"bytes=2097052-"}})
			if open.body != string(video[len(video)-100:]) || open.header.Get("X-Cache") != "" {
				t.Fatalf("open-ended range bypass mismatch: status=%d body=%d range=%q x-cache=%q", open.status, len(open.body), open.header.Get("Content-Range"), open.header.Get("X-Cache"))
			}
		}
		if got := counters.count("GET /video "); got != beforeOpen+2 {
			t.Fatalf("open-ended ranges should bypass cache: origins=%d want=%d", got, beforeOpen+2)
		}

		beforeSuffix := counters.count("GET /video ")
		for range 2 {
			suffix := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", http.Header{"Range": {"bytes=-100"}})
			if suffix.body != string(video[len(video)-100:]) || suffix.header.Get("X-Cache") != "HIT" {
				t.Fatalf("suffix range was not served from cache: body=%d x-cache=%q", len(suffix.body), suffix.header.Get("X-Cache"))
			}
		}
		if got := counters.count("GET /video "); got != beforeSuffix {
			t.Fatalf("suffix ranges should be served from cache: origins=%d want=%d", got, beforeSuffix)
		}

		beforeInvalid := counters.count("GET /video ")
		invalidResponses := make([]edgeResponse, 0, 2)
		for range 2 {
			invalid := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", http.Header{"Range": {"bytes=3000000-3000100"}})
			invalidResponses = append(invalidResponses, invalid)
			if invalid.status != http.StatusRequestedRangeNotSatisfiable {
				t.Fatalf("unsatisfiable range status=%d", invalid.status)
			}
		}
		if got := counters.count("GET /video "); got != beforeInvalid ||
			invalidResponses[0].header.Get("X-Cache") != "HIT" || invalidResponses[1].header.Get("X-Cache") != "HIT" {
			t.Fatalf("cached full representation did not reproduce 416: origins=%d want=%d first_x_cache=%q second_x_cache=%q first_status=%q second_status=%q",
				got, beforeInvalid, invalidResponses[0].header.Get("X-Cache"), invalidResponses[1].header.Get("X-Cache"),
				invalidResponses[0].header.Get("Cache-Status"), invalidResponses[1].header.Get("Cache-Status"))
		}

		beforeIfRange := counters.count("GET /video ")
		mismatchHeaders := http.Header{"Range": {"bytes=600-699"}, "If-Range": {"Wed, 21 Oct 2015 07:28:00 GMT"}}
		mismatch := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", mismatchHeaders)
		mismatchHit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", mismatchHeaders)
		if mismatch.status != http.StatusOK || mismatch.body != string(video) || mismatchHit.body != mismatch.body || mismatch.header.Get("X-Cache") != "" {
			t.Fatal("mismatched If-Range response was not isolated")
		}
		matchHeaders := http.Header{"Range": {"bytes=700-799"}, "If-Range": {first.header.Get("Last-Modified")}}
		matched := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", matchHeaders)
		matchedHit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", matchHeaders)
		if matched.status != http.StatusPartialContent || matched.body != string(video[700:800]) || matchedHit.body != matched.body || matched.header.Get("X-Cache") != "" {
			t.Fatal("matching If-Range response was not cached separately")
		}
		if got := counters.count("GET /video "); got != beforeIfRange+4 {
			t.Fatalf("If-Range bypass used %d origins, want %d", got, beforeIfRange+4)
		}

		beforeFull := counters.count("GET /video ")
		full := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", nil)
		fullHit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", nil)
		if len(full.body) != len(video) || full.header.Get("X-Cache") != "HIT" || fullHit.header.Get("X-Cache") != "HIT" || counters.count("GET /video ") != beforeFull {
			t.Fatalf("large full object was not cached: size=%d x-cache=%q origins=%d", len(full.body), fullHit.header.Get("X-Cache"), counters.count("GET /video "))
		}

		config.Version++
		cache.CacheRangeRequests = false
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		beforeBypass := counters.count("GET /video ")
		for range 2 {
			bypassed := requestEdge(t, port, config.Domains[0], http.MethodGet, "/video", http.Header{"Range": {"bytes=500-599"}})
			if bypassed.status != http.StatusPartialContent || bypassed.body != string(video[500:600]) || bypassed.header.Get("X-Cache") != "" {
				t.Fatalf("disabled range cache did not bypass: status=%d body=%d x-cache=%q", bypassed.status, len(bypassed.body), bypassed.header.Get("X-Cache"))
			}
		}
		if got := counters.count("GET /video "); got != beforeBypass+2 {
			t.Fatalf("disabled range cache origin requests=%d, want %d", got, beforeBypass+2)
		}
		config.Version++
		cache.CacheRangeRequests = true
		config.Cache = toMap(t, cache)
		reloadSite(t, config)

		requestEdgeExpectReadError(t, port, config.Domains[0], "/interrupted")
		complete := requestEdge(t, port, config.Domains[0], http.MethodGet, "/interrupted", nil)
		hit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/interrupted", nil)
		if complete.body != "/interrupted:2:" || hit.body != complete.body || counters.count("GET /interrupted ") != 2 {
			t.Fatalf("partial response polluted cache: complete=%q hit=%q origins=%d", complete.body, hit.body, counters.count("GET /interrupted "))
		}
	})

	t.Run("concurrent unique misses release resources", func(t *testing.T) {
		debug.FreeOSMemory()
		baselineGoroutines := runtime.NumGoroutine()
		currentProcess, err := process.NewProcess(int32(os.Getpid()))
		if err != nil {
			t.Fatal(err)
		}
		baselineMemory, err := currentProcess.MemoryInfo()
		if err != nil {
			t.Fatal(err)
		}
		baselineStats := cachefs.Stats(manager.nodeConfig.CacheDirectory)

		const requests = 512
		jobs := make(chan int)
		requestErrors := make(chan error, requests)
		var workers sync.WaitGroup
		for range 64 {
			workers.Add(1)
			go func() {
				defer workers.Done()
				for sequence := range jobs {
					request, requestErr := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+"/unique-miss?_bench="+strconv.Itoa(sequence), nil)
					if requestErr == nil {
						request.Host = config.Domains[0]
						var response *http.Response
						response, requestErr = edgeTestClient.Do(request)
						if requestErr == nil {
							_, requestErr = io.Copy(io.Discard, response.Body)
							requestErr = errors.Join(requestErr, response.Body.Close())
							if response.StatusCode != http.StatusOK {
								requestErr = errors.Join(requestErr, fmt.Errorf("status %d", response.StatusCode))
							}
						}
					}
					if requestErr != nil {
						requestErrors <- requestErr
					}
				}
			}()
		}
		for sequence := range requests {
			jobs <- sequence
		}
		close(jobs)
		workers.Wait()
		close(requestErrors)
		for requestErr := range requestErrors {
			t.Errorf("unique MISS request failed: %v", requestErr)
		}

		cachefs.Drain(manager.nodeConfig.CacheDirectory)
		debug.FreeOSMemory()
		finalMemory, err := currentProcess.MemoryInfo()
		if err != nil {
			t.Fatal(err)
		}
		finalStats := cachefs.Stats(manager.nodeConfig.CacheDirectory)
		if growth := runtime.NumGoroutine() - baselineGoroutines; growth > 256 {
			t.Errorf("goroutine growth=%d, want at most 256", growth)
		}
		if finalMemory.RSS > baselineMemory.RSS+256<<20 {
			t.Errorf("RSS growth=%d, want at most %d", finalMemory.RSS-baselineMemory.RSS, 256<<20)
		}
		if misses := finalStats.Misses - baselineStats.Misses; misses < requests {
			t.Errorf("MISS delta=%d, want at least %d", misses, requests)
		}
		if finalStats.WriteQueueDepth != 0 || finalStats.WriteQueueBytes != 0 || finalStats.InflightWrites != 0 {
			t.Errorf("cache writes did not drain: depth=%d bytes=%d inflight=%d", finalStats.WriteQueueDepth, finalStats.WriteQueueBytes, finalStats.InflightWrites)
		}
		if finalStats.RejectedWrites != baselineStats.RejectedWrites || finalStats.WriteQueueRejections != baselineStats.WriteQueueRejections {
			t.Errorf("cache rejected writes: capacity=%d queue=%d", finalStats.RejectedWrites-baselineStats.RejectedWrites, finalStats.WriteQueueRejections-baselineStats.WriteQueueRejections)
		}
	})

	t.Run("URL prefix tag and all purge change actual cache contents", func(t *testing.T) {
		primeCache(t, counters, port, config.Domains[0], "/purge/url")
		result, err := manager.PurgeDetailed(edgeprotocol.PurgeRequest{SiteID: config.SiteID, Type: "URL", Values: []string{"/purge/url"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Objects != 1 {
			t.Fatalf("URL purge objects=%d, want 1", result.Objects)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/purge/url", nil)
		if counters.count("GET /purge/url ") != 2 {
			t.Fatalf("URL purge did not evict cached response")
		}

		primeCache(t, counters, port, config.Domains[0], "/prefix/a")
		primeCache(t, counters, port, config.Domains[0], "/prefix/b")
		result, err = manager.PurgeDetailed(edgeprotocol.PurgeRequest{SiteID: config.SiteID, Type: "PREFIX", Values: []string{"/prefix/"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Objects != 2 {
			t.Fatalf("prefix purge objects=%d, want 2", result.Objects)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/prefix/a", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/prefix/b", nil)
		if counters.count("GET /prefix/a ") != 2 || counters.count("GET /prefix/b ") != 2 {
			t.Fatalf("prefix purge did not evict both responses")
		}

		primeCache(t, counters, port, config.Domains[0], "/tagged")
		result, err = manager.PurgeDetailed(edgeprotocol.PurgeRequest{SiteID: config.SiteID, Type: "TAG", Values: []string{"group-a"}})
		if err != nil {
			t.Fatal(err)
		}
		if result.Objects != 1 {
			t.Fatalf("tag purge objects=%d, want 1", result.Objects)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/tagged", nil)
		if counters.count("GET /tagged ") != 2 {
			t.Fatalf("tag purge did not evict tagged response")
		}

		primeCache(t, counters, port, config.Domains[0], "/purge/all")
		cachePath := filepath.Join(manager.nodeConfig.CacheDirectory, config.SiteID)
		beforeAll := cachefs.Stats(cachePath).Entries
		result, err = manager.PurgeDetailed(edgeprotocol.PurgeRequest{SiteID: config.SiteID, Type: "ALL"})
		if err != nil {
			t.Fatal(err)
		}
		if result.Objects != int(beforeAll) || cachefs.Stats(cachePath).Entries != 0 {
			t.Fatalf("all purge objects=%d, want %d; remaining=%d", result.Objects, beforeAll, cachefs.Stats(cachePath).Entries)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/purge/all", nil)
		if counters.count("GET /purge/all ") != 2 {
			t.Fatalf("all purge did not evict cached response")
		}
	})

	t.Run("external PURGE method is rejected without evicting", func(t *testing.T) {
		primeCache(t, counters, port, config.Domains[0], "/external-purge")
		response := requestEdge(t, port, config.Domains[0], "PURGE", "/external-purge", nil)
		if response.status != http.StatusMethodNotAllowed {
			t.Fatalf("PURGE status=%d body=%q", response.status, response.body)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/external-purge", nil)
		if counters.count("GET /external-purge ") != 1 {
			t.Fatal("external PURGE evicted the cached URL")
		}
	})

	t.Run("stale if error and response header switches", func(t *testing.T) {
		config.Version++
		cache.Rules[0].TTL.DefaultSeconds = 2
		cache.Rules[0].TTL.Status["200"] = 2
		cache.Stale.Enabled = true
		cache.Stale.IfErrorSeconds = 2
		cache.Stale.WhileRevalidateSeconds = 0
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		staleBodies := make(map[string]string)
		staleOriginCounts := make(map[string]int)
		primeStale := func(path string) edgeResponse {
			first := requestEdge(t, port, config.Domains[0], http.MethodGet, path, nil)
			deadline := time.Now().Add(2 * time.Second)
			for {
				cached := requestEdge(t, port, config.Domains[0], http.MethodGet, path, nil)
				if cached.header.Get("X-Cache") == "HIT" {
					staleBodies[path] = cached.body
					staleOriginCounts[path] = counters.count("GET " + path + " ")
					return first
				}
				if time.Now().After(deadline) {
					t.Fatalf("failed to prime %s: x-cache=%q origins=%d", path, cached.header.Get("X-Cache"), counters.count("GET "+path+" "))
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
		first := primeStale("/stale")
		if got := first.header.Get("Cache-Control"); got != "public, s-maxage=2, max-age=2, stale-if-error=2" {
			t.Fatalf("stale cache control=%q", got)
		}
		for _, path := range []string{"/stale-500", "/stale-503", "/stale-504", "/stale-interrupted", "/stale-non-error"} {
			primeStale(path)
		}
		time.Sleep(2100 * time.Millisecond)
		staleOriginFailure.Store(true)
		for _, path := range []string{"/stale", "/stale-500", "/stale-503", "/stale-504", "/stale-interrupted"} {
			stale := requestEdge(t, port, config.Domains[0], http.MethodGet, path, nil)
			if stale.status != http.StatusOK || stale.body != staleBodies[path] || stale.header.Get("X-Cache") != "STALE" {
				t.Fatalf("%s stale response status=%d body=%q want=%q x-cache=%q stats=%#v", path, stale.status, stale.body, staleBodies[path], stale.header.Get("X-Cache"), cachefs.Stats(cacheDirectory))
			}
			if count := counters.count("GET " + path + " "); count != staleOriginCounts[path]+1 {
				t.Fatalf("%s stale revalidation origin count=%d, want %d", path, count, staleOriginCounts[path]+1)
			}
		}
		nonError := requestEdge(t, port, config.Domains[0], http.MethodGet, "/stale-non-error", nil)
		if nonError.status != http.StatusNotFound || nonError.header.Get("X-Cache") == "STALE" {
			t.Fatalf("non-error response incorrectly used stale: status=%d x-cache=%q", nonError.status, nonError.header.Get("X-Cache"))
		}
		time.Sleep(2100 * time.Millisecond)
		expired := requestEdge(t, port, config.Domains[0], http.MethodGet, "/stale", nil)
		staleOriginFailure.Store(false)
		if expired.status != http.StatusBadGateway || expired.header.Get("X-Cache") == "STALE" {
			t.Fatalf("stale-if-error exceeded window: status=%d x-cache=%q", expired.status, expired.header.Get("X-Cache"))
		}

		config.Version++
		cache.Stale.WhileRevalidateSeconds = 30
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		swrFirst := requestEdge(t, port, config.Domains[0], http.MethodGet, "/swr", nil)
		time.Sleep(2100 * time.Millisecond)
		swrOriginDelay.Store(true)
		started := time.Now()
		swrStale := requestEdge(t, port, config.Domains[0], http.MethodGet, "/swr", nil)
		elapsed := time.Since(started)
		if swrStale.body != swrFirst.body || swrStale.header.Get("X-Cache") != "STALE" || elapsed >= 280*time.Millisecond {
			t.Fatalf("SWR did not return stale immediately: body=%q x-cache=%q elapsed=%s", swrStale.body, swrStale.header.Get("X-Cache"), elapsed)
		}
		deadline := time.Now().Add(2 * time.Second)
		for counters.count("GET /swr ") < 2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		swrOriginDelay.Store(false)
		var refreshed edgeResponse
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			refreshed = requestEdge(t, port, config.Domains[0], http.MethodGet, "/swr", nil)
			if refreshed.body != swrFirst.body {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if counters.count("GET /swr ") < 2 || refreshed.body == swrFirst.body {
			t.Fatalf("SWR background refresh failed: first=%q refreshed=%q origins=%d", swrFirst.body, refreshed.body, counters.count("GET /swr "))
		}

		config.Version++
		cache.ResponseHeaders.XCache = false
		cache.ResponseHeaders.Age = false
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/headers-off", nil)
		headersOff := requestEdge(t, port, config.Domains[0], http.MethodGet, "/headers-off", nil)
		if headersOff.header.Get("X-Cache") != "" || headersOff.header.Get("Age") != "" {
			t.Fatalf("cache response headers were not disabled: %v", headersOff.header)
		}
	})

	t.Run("site cache and all purge are isolated", func(t *testing.T) {
		config.Version++
		cache.Rules[0].TTL.DefaultSeconds = 120
		cache.Rules[0].TTL.Status["200"] = 120
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		secondCounters := &originCounters{values: map[string]int{}}
		secondOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count := secondCounters.increment(r.Method + " " + r.URL.Path + " ")
			_, _ = fmt.Fprintf(w, "second:%d", count)
		}))
		defer secondOrigin.Close()

		second := config
		second.SiteID = "cache-site-2"
		second.Version = 1
		second.Domains = []string{"cache-2.example.test"}
		second.Origins = []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(secondOrigin.URL, "http://")}}
		reloadSite(t, second)
		primeCache(t, counters, port, config.Domains[0], "/isolation")
		primeCache(t, secondCounters, port, second.Domains[0], "/isolation")
		if err := manager.Purge(context.Background(), edgeprotocol.PurgeRequest{SiteID: config.SiteID, Type: "ALL"}); err != nil {
			t.Fatal(err)
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/isolation", nil)
		requestEdge(t, port, second.Domains[0], http.MethodGet, "/isolation", nil)
		if counters.count("GET /isolation ") != 2 {
			t.Fatal("site one cache was not purged")
		}
		if secondCounters.count("GET /isolation ") != 1 {
			t.Fatal("site two cache was incorrectly purged")
		}
	})

	t.Run("ordered rules apply independent expiration", func(t *testing.T) {
		config.Version++
		cache.Rules = []cachepolicy.CacheRule{
			{
				Name: "Assets",
				TTL:  cachepolicy.CacheTTL{DefaultSeconds: 7, Status: map[string]int{}},
				Conditions: cachepolicy.CacheConditions{GroupOperator: "OR", Groups: []cachepolicy.CacheConditionGroup{{
					Operator: "OR", Rules: []cachepolicy.CacheConditionRule{{Type: "PATH_PREFIX", Values: []string{"/assets/"}}},
				}}},
			},
			{
				Name: "Fallback",
				TTL:  cachepolicy.CacheTTL{DefaultSeconds: 13, Status: map[string]int{}},
				Conditions: cachepolicy.CacheConditions{GroupOperator: "OR", Groups: []cachepolicy.CacheConditionGroup{{
					Operator: "OR", Rules: []cachepolicy.CacheConditionRule{{Type: "ALL"}},
				}}},
			},
		}
		config.Cache = toMap(t, cache)
		reloadSite(t, config)
		asset := requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/per-rule", nil)
		fallback := requestEdge(t, port, config.Domains[0], http.MethodGet, "/per-rule", nil)
		if !strings.Contains(asset.header.Get("Cache-Control"), "s-maxage=7") {
			t.Fatalf("asset rule TTL was not applied: cache-control=%q x-cache=%q policy=%#v", asset.header.Get("Cache-Control"), asset.header.Get("X-Cache"), config.Cache)
		}
		if !strings.Contains(fallback.header.Get("Cache-Control"), "s-maxage=13") {
			t.Fatalf("fallback rule TTL was not applied: %q", fallback.header.Get("Cache-Control"))
		}
	})

	t.Run("grouped cache expressions control real caching", func(t *testing.T) {
		config.Version++
		cache.Rules = []cachepolicy.CacheRule{{
			Name: "Grouped",
			TTL:  cachepolicy.CacheTTL{DefaultSeconds: 120, Status: map[string]int{"200": 120}},
			Conditions: cachepolicy.CacheConditions{
				GroupOperator: "AND",
				Groups: []cachepolicy.CacheConditionGroup{
					{Operator: "OR", Rules: []cachepolicy.CacheConditionRule{{Type: "EXTENSION", Values: []string{"css"}}, {Type: "PATH_PREFIX", Values: []string{"/assets/"}}}},
					{Operator: "AND", Rules: []cachepolicy.CacheConditionRule{{Type: "PATH_REGEX", Value: `^/assets/`}}},
				},
			},
		}}
		config.Cache = toMap(t, cache)
		reloadSite(t, config)

		requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/app.js", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/app.js", nil)
		if counters.count("GET /assets/app.js ") != 1 {
			t.Fatalf("matching grouped expression did not cache")
		}
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/app.css", nil)
		requestEdge(t, port, config.Domains[0], http.MethodGet, "/app.css", nil)
		if counters.count("GET /app.css ") != 2 {
			t.Fatalf("outer AND expression should bypass cache")
		}
	})
}

func TestAgentCacheStaleETagRefreshReturnsRepresentation(t *testing.T) {
	ensureAgentLogSink(t)
	var originRequests atomic.Int32
	var conditionalRequests atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := originRequests.Add(1)
		w.Header().Set("Cache-Control", "public, max-age=120")
		w.Header().Set("ETag", `"asset-v1"`)
		if strings.Contains(r.Header.Get("If-None-Match"), `"asset-v1"`) {
			conditionalRequests.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = fmt.Fprintf(w, "asset-body-%d", count)
	}))
	defer origin.Close()

	port := freePort(t)
	cacheDirectory := filepath.Join(t.TempDir(), "cache")
	t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDirectory, 1<<40, 0))
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(port))
	manager.nodeConfig = NodeConfig{
		CacheDirectory:      cacheDirectory,
		MaxSizeBytes:        64 << 20,
		MaxDiskUsagePercent: 90,
	}
	defer manager.Stop()

	cache := cachePolicyWithCatchAllRule()
	cache.Rules[0].TTL.DefaultSeconds = 1
	cache.Rules[0].TTL.Status["200"] = 1
	cache.Rules[0].TTL.ClientSeconds = 1
	cache.Stale.WhileRevalidateSeconds = 30
	config := SiteConfig{
		SiteID:   "cache-stale-304-site",
		Version:  1,
		Domains:  []string{"cache-stale-304.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		Cache:    toMap(t, cache),
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatal(err)
	}

	first := requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/app.js", nil)
	if first.status != http.StatusOK || first.body == "" {
		t.Fatalf("failed to prime cached asset: status=%d body=%q", first.status, first.body)
	}
	time.Sleep(1100 * time.Millisecond)

	stale := requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/app.js", nil)
	if stale.status != http.StatusOK || stale.body != first.body || stale.header.Get("X-Cache") != "STALE" {
		t.Fatalf("stale ETag response was not served: status=%d body=%q want=%q x-cache=%q origins=%d conditional=%d stats=%#v",
			stale.status, stale.body, first.body, stale.header.Get("X-Cache"), originRequests.Load(),
			conditionalRequests.Load(), cachefs.Stats(cacheDirectory))
	}
	deadline := time.Now().Add(2 * time.Second)
	for originRequests.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	hit := requestEdge(t, port, config.Domains[0], http.MethodGet, "/assets/app.js", nil)
	if hit.status != http.StatusOK || hit.body != first.body || originRequests.Load() != 2 || conditionalRequests.Load() != 1 {
		t.Fatalf("304 refresh did not preserve the cached representation: status=%d body=%q first=%q x-cache=%q origins=%d conditional=%d",
			hit.status, hit.body, first.body, hit.header.Get("X-Cache"), originRequests.Load(), conditionalRequests.Load())
	}
}

func TestAgentCacheCompressionSharesObjectAcrossAcceptEncoding(t *testing.T) {
	ensureAgentLogSink(t)
	var originRequests atomic.Int32
	body := bytes.Repeat([]byte("shared representation "), 128)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originRequests.Add(1)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(body)
	}))
	defer origin.Close()

	port := freePort(t)
	cacheDirectory := filepath.Join(t.TempDir(), "cache")
	t.Cleanup(cachefs.OverrideDiskUsageForTesting(cacheDirectory, 1<<40, 0))
	manager := NewConfigManager(filepath.Join(t.TempDir(), "sites.json"), ":"+strconv.Itoa(port))
	manager.nodeConfig = NodeConfig{
		CacheDirectory:      cacheDirectory,
		MaxSizeBytes:        64 << 20,
		MaxDiskUsagePercent: 90,
	}
	defer manager.Stop()

	cache := cachePolicyWithCatchAllRule()
	// Simulate a policy stored before Accept-Encoding became compression-managed.
	cache.CacheKey.Headers = []string{"Accept-Encoding"}
	compression := cachepolicy.DefaultCompressionPolicy()
	compression.Enabled = true
	compression.MinimumLength = 1
	config := SiteConfig{
		SiteID:      "cache-compression-site",
		Version:     1,
		Domains:     []string{"cache-compression.example.test"},
		Listener:    ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:     []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		Cache:       toMap(t, cache),
		Compression: toMap(t, compression),
	}
	if err := manager.ApplySite(config); err != nil {
		t.Fatal(err)
	}

	br := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.txt", http.Header{"Accept-Encoding": {"br"}})
	gzip := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.txt", http.Header{"Accept-Encoding": {"gzip"}})
	identity := requestEdge(t, port, config.Domains[0], http.MethodGet, "/asset.txt", http.Header{"Accept-Encoding": {"identity"}})
	if got := originRequests.Load(); got != 1 {
		t.Fatalf("Accept-Encoding fragmented the cached object: origin requests=%d", got)
	}
	if br.header.Get("Content-Encoding") != "br" || gzip.header.Get("Content-Encoding") != "gzip" || identity.header.Get("Content-Encoding") != "" {
		t.Fatalf("unexpected negotiated encodings: br=%q gzip=%q identity=%q", br.header.Get("Content-Encoding"), gzip.header.Get("Content-Encoding"), identity.header.Get("Content-Encoding"))
	}
	if br.header.Get("X-Cache") != "MISS" || gzip.header.Get("X-Cache") != "HIT" || identity.header.Get("X-Cache") != "HIT" {
		t.Fatalf("unexpected cache statuses: br=%q gzip=%q identity=%q", br.header.Get("X-Cache"), gzip.header.Get("X-Cache"), identity.header.Get("X-Cache"))
	}
	if identity.body != string(body) {
		t.Fatal("identity response did not preserve the cached representation")
	}
}

type edgeResponse struct {
	status int
	body   string
	header http.Header
}

// edgeTestClient disables keep-alive reuse: ApplySite reloads Caddy, which
// severs idle connections and would otherwise surface as spurious
// "connection reset by peer" failures on the next request.
var edgeTestClient = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

func requestEdge(t *testing.T, port int, host, method, path string, headers http.Header) edgeResponse {
	t.Helper()
	request, err := http.NewRequest(method, "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = host
	request.Header = headers.Clone()
	response, err := edgeTestClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read response body: %v (status=%d bytes=%d content-length=%d encoding=%q headers=%v)",
			err, response.StatusCode, len(body), response.ContentLength, response.Header.Get("Content-Encoding"), response.Header)
	}
	return edgeResponse{status: response.StatusCode, body: string(body), header: response.Header.Clone()}
}

func requestEdgeExpectReadError(t *testing.T, port int, host, path string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = host
	response, err := edgeTestClient.Do(request)
	if err != nil {
		return
	}
	defer response.Body.Close()
	body, readErr := io.ReadAll(response.Body)
	if readErr == nil && response.StatusCode != http.StatusBadGateway && response.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("interrupted upstream returned status=%d body=%q", response.StatusCode, body)
	}
}

func primeCache(t *testing.T, counters *originCounters, port int, host, path string) {
	t.Helper()
	requestEdge(t, port, host, http.MethodGet, path, nil)
	requestEdge(t, port, host, http.MethodGet, path, nil)
	if count := counters.count("GET " + path + " "); count != 1 {
		t.Fatalf("failed to prime %s, origin count=%d", path, count)
	}
}
