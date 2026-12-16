package simplefs

import (
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHotCacheGlobalAndLocalLRU(t *testing.T) {
	a, b := newTestProvider(t, t.TempDir(), 0), newTestProvider(t, t.TempDir(), 0)
	if a.hot != b.hot || a.hot.limit != 64<<20 {
		t.Fatal("providers must share a single 64 MiB budget")
	}
	cache := &hotCache{limit: 8}
	a.hot, b.hot = cache, cache
	req := httptest.NewRequest("GET", "http://example.test", nil)
	warm := func(p *provider, key string) {
		t.Helper()
		if err := p.SetMultiLevel(key, key, cachedResponse("body"), nil, "", time.Minute, key); err != nil {
			t.Fatal(err)
		}
		resp, err := p.readHTTPResponse(key, req)
		if err != nil || resp == nil {
			t.Fatalf("warm %s: %v", key, err)
		}
		resp.Body.Close()
	}
	hit := func(p *provider, key string, want bool) {
		t.Helper()
		_, ok := p.lookupDirectFreshBytes([]byte(key), req)
		if ok != want {
			t.Fatalf("%s hit=%v, want %v", key, ok, want)
		}
	}
	warm(a, "a1")
	warm(b, "b1")
	hit(a, "a1", true)
	warm(a, "a2")
	hit(b, "b1", false)
	hit(a, "a1", true)
	if cache.bytes != 8 || a.hotBytes != 8 || b.hotBytes != 0 {
		t.Fatal("incorrect global eviction accounting")
	}
	a.setHotLimit(limits{maxBytes: 4})
	hit(a, "a2", false)
	hit(a, "a1", true)
	warm(b, "b2")
	warm(a, "a3")
	hit(a, "a1", false)
	hit(b, "b2", true)
	if err := a.Reset(); err != nil {
		t.Fatal(err)
	}
	if cache.bytes != 4 || a.hotBytes != 0 {
		t.Fatal("reset did not release only the first site")
	}
	hit(b, "b2", true)
	b.closeIndex()
	if cache.bytes != 0 || cache.lru.Len() != 0 {
		t.Fatal("close retained hot bodies")
	}
}

func TestHotCacheConcurrentColdReadersShareBody(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), 0)
	body := strings.Repeat("abc", 64000)
	if err := p.SetMultiLevel("key", "key", cachedResponse(body), nil, "", time.Minute, "key"); err != nil {
		t.Fatal(err)
	}
	const readers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	pointers := make([]*byte, readers)
	for i := range readers {
		wg.Go(func() {
			<-start
			resp, err := p.readHTTPResponse("key", httptest.NewRequest("GET", "http://example.test", nil))
			if err != nil || resp == nil {
				t.Errorf("read: %v", err)
				return
			}
			defer resp.Body.Close()
			b, ok := resp.Body.(*pooledResponseBody)
			if !ok || len(b.mem) != len(body) {
				t.Error("expected in-memory response")
				return
			}
			pointers[i] = &b.mem[0]
			if n, err := io.Copy(io.Discard, b); err != nil || n != int64(len(body)) {
				t.Errorf("read %d: %v", n, err)
			}
		})
	}
	close(start)
	wg.Wait()
	for _, ptr := range pointers {
		if ptr == nil || ptr != pointers[0] {
			t.Fatal("cold readers did not share one body")
		}
	}
	if p.hotBytes != uint64(len(body)) || p.hotLRU.Len() != 1 {
		t.Fatal("duplicate cache admission")
	}
}

func TestHotCacheEvictionPreservesActiveReaders(t *testing.T) {
	p := newTestProvider(t, t.TempDir(), 0)
	if err := p.SetMultiLevel("key", "key", cachedResponse("original"), nil, "", time.Minute, "key"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://example.test", nil)
	resp, err := p.readHTTPResponse("key", req)
	if err != nil || resp == nil {
		t.Fatalf("warm: %v", err)
	}
	defer resp.Body.Close()
	p.setHotLimit(limits{maxBytes: 1})
	if _, ok := p.lookupDirectFreshBytes([]byte("key"), req); ok {
		t.Fatal("oversized object still cached")
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "original" {
		t.Fatalf("active reader got %q: %v", got, err)
	}
}
