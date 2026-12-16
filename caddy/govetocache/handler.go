package govetocache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"goveto-edge/caddy/simplefs"
	"goveto-edge/internal/cacherange"
	"goveto-edge/internal/httpconditional"
	"goveto-edge/internal/policy"
)

type Handler struct {
	SiteID                  string         `json:"site_id"`
	Path                    string         `json:"path"`
	AutoMaxSize             bool           `json:"auto_max_size"`
	MaxSizeBytes            uint64         `json:"max_size_bytes"`
	MaxDiskUsagePercent     int            `json:"max_disk_usage_percent"`
	KeyParts                []string       `json:"key_parts"`
	// KeyNamespace partitions keys sharing one storage. purgeKey deliberately
	// ignores it, so a URL purge clears every namespace variant of that URL.
	KeyNamespace            string         `json:"key_namespace,omitempty"`
	KeyHeaders              []string       `json:"key_headers,omitempty"`
	KeyQueryNormalize       bool           `json:"key_query_normalize,omitempty"`
	KeyQueryInclude         []string       `json:"key_query_include,omitempty"`
	KeyQueryExclude         []string       `json:"key_query_exclude,omitempty"`
	KeyCookies              []string       `json:"key_cookies,omitempty"`
	HashKey                 bool           `json:"hash_key,omitempty"`
	HideKey                 bool           `json:"hide_key,omitempty"`
	DefaultTTL              int            `json:"default_ttl"`
	StatusTTL               map[string]int `json:"status_ttl,omitempty"`
	StaleIfErrorTTL         int            `json:"stale_if_error_ttl,omitempty"`
	StaleWhileRevalidateTTL int            `json:"stale_while_revalidate_ttl,omitempty"`
	MaxBodyBytes            uint64         `json:"max_body_bytes"`
	// Coalesce collapses concurrent misses on the same key into one origin fetch.
	// Only the leader observes origin 1xx responses (e.g. 103 Early Hints);
	// waiters block until the final response is cached and then see a HIT.
	Coalesce           bool     `json:"coalesce,omitempty"`
	XCache             bool     `json:"x_cache"`
	Age                bool     `json:"age"`
	Debug              bool     `json:"debug,omitempty"`
	OverrideClientTTL  bool     `json:"override_client_ttl,omitempty"`
	ClientTTL          int      `json:"client_ttl,omitempty"`
	BypassCacheControl []string `json:"bypass_cache_control,omitempty"`
	SurrogateKeyHeader string   `json:"surrogate_key_header,omitempty"`
	storage            *simplefs.Storage
	flightsMu          sync.Mutex
	flights            map[string]*flight
	logger             *zap.Logger
	statusTTL          map[int]int
	canonicalKeyHdrs   []string
	lowerQueryInclude  []string
	lowerQueryExclude  []string
}

type flight struct {
	done chan struct{}
}

var cacheableStatus = map[int]struct{}{
	200: {}, 203: {}, 204: {}, 206: {}, 300: {}, 301: {}, 404: {}, 405: {}, 410: {}, 414: {}, 501: {},
}

func init() { caddy.RegisterModule(new(Handler)) }

func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.goveto_cache", New: func() caddy.Module { return new(Handler) }}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger(h)
	h.flights = map[string]*flight{}
	if len(h.StatusTTL) > 0 {
		h.statusTTL = make(map[int]int, len(h.StatusTTL))
		for codeStr, ttl := range h.StatusTTL {
			if code, err := strconv.Atoi(codeStr); err == nil {
				h.statusTTL[code] = ttl
			}
		}
	}
	if len(h.KeyHeaders) > 0 {
		h.canonicalKeyHdrs = make([]string, 0, len(h.KeyHeaders))
		for _, name := range h.KeyHeaders {
			if !strings.EqualFold(name, "Accept-Encoding") {
				h.canonicalKeyHdrs = append(h.canonicalKeyHdrs, http.CanonicalHeaderKey(name))
			}
		}
	}
	if len(h.KeyQueryInclude) > 0 {
		h.lowerQueryInclude = make([]string, len(h.KeyQueryInclude))
		for i, name := range h.KeyQueryInclude {
			h.lowerQueryInclude[i] = strings.ToLower(name)
		}
	}
	if len(h.KeyQueryExclude) > 0 {
		h.lowerQueryExclude = make([]string, len(h.KeyQueryExclude))
		for i, name := range h.KeyQueryExclude {
			h.lowerQueryExclude[i] = strings.ToLower(name)
		}
	}
	maxStale := max(h.StaleIfErrorTTL, h.StaleWhileRevalidateTTL)
	storage, err := simplefs.Acquire(simplefs.Config{
		Path: h.Path, AutoMaxSize: h.AutoMaxSize, MaxSizeBytes: h.MaxSizeBytes,
		MaxDiskUsagePercent: h.MaxDiskUsagePercent, Stale: time.Duration(maxStale) * time.Second,
	}, h.logger.Sugar())
	if err != nil {
		return fmt.Errorf("open cache storage for site %s: %w", h.SiteID, err)
	}
	h.storage = storage
	return nil
}

func (h *Handler) Cleanup() error {
	if h.storage == nil {
		return nil
	}
	return h.storage.Close()
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if len(r.Header["Authorization"]) > 0 && r.Header["Authorization"][0] != "" {
		return next.ServeHTTP(w, r)
	}
	var stack [256]byte
	rawBuf := h.appendCacheKey(stack[:0], r, nil)
	var hexBuf [sha256.Size * 2]byte
	lookupBuf := rawBuf
	if h.HashKey {
		sum := sha256.Sum256(rawBuf)
		hex.Encode(hexBuf[:], sum[:])
		lookupBuf = hexBuf[:]
	}
	if direct, ok := h.storage.LookupDirectFreshBytes(lookupBuf, r); ok {
		debugKey := ""
		if h.Debug && !h.HideKey {
			debugKey = string(rawBuf)
		}
		return h.serveDirectCached(w, r, direct, debugKey)
	}
	var baseRaw, baseKey string
	if h.HashKey {
		baseKey = string(lookupBuf)
		if h.Debug && !h.HideKey {
			baseRaw = string(rawBuf)
		} else {
			baseRaw = baseKey
		}
	} else {
		baseRaw = string(rawBuf)
		baseKey = baseRaw
	}
	fresh, stale, metadata := h.storage.LookupEntryFull(baseKey, r)
	if len(metadata.Headers) > 0 {
		applyRevalidatedHeaders(fresh, metadata.Headers)
		applyRevalidatedHeaders(stale, metadata.Headers)
	}
	if fresh != nil {
		if stale != nil {
			_ = stale.Body.Close()
		}
		return h.serveCached(w, fresh, "HIT", baseRaw, metadata)
	}
	if stale != nil && withinStaleWindow(metadata.FreshUntil, h.StaleWhileRevalidateTTL) {
		flightKey := baseKey + "\x00" + metadata.StorageKey
		if h.beginFlight(flightKey) != nil {
			request := detachedRequest(r)
			go func() {
				defer h.endFlight(flightKey)
				h.refresh(request, next, baseRaw, baseKey)
			}()
		}
		return h.serveCached(w, stale, "STALE", baseRaw, metadata)
	}

	if h.Coalesce {
		if waiting := h.beginFlight(baseKey); waiting == nil {
			select {
			case <-r.Context().Done():
				if stale != nil {
					_ = stale.Body.Close()
				}
				return r.Context().Err()
			case <-h.flightDone(baseKey):
			}
			fresh, _, metadata = h.storage.LookupEntryFull(baseKey, r)
			applyRevalidatedHeaders(fresh, metadata.Headers)
			if fresh != nil {
				if stale != nil {
					_ = stale.Body.Close()
				}
				return h.serveCached(w, fresh, "HIT", baseRaw, metadata)
			}
		} else {
			defer h.endFlight(baseKey)
		}
	}
	return h.fetchAndServe(w, r, next, baseRaw, baseKey, stale, metadata)
}

func (h *Handler) beginFlight(key string) *flight {
	h.flightsMu.Lock()
	defer h.flightsMu.Unlock()
	if existing := h.flights[key]; existing != nil {
		return nil
	}
	f := &flight{done: make(chan struct{})}
	h.flights[key] = f
	return f
}

func (h *Handler) flightDone(key string) <-chan struct{} {
	h.flightsMu.Lock()
	defer h.flightsMu.Unlock()
	if current := h.flights[key]; current != nil {
		return current.done
	}
	done := make(chan struct{})
	close(done)
	return done
}

func (h *Handler) endFlight(key string) {
	h.flightsMu.Lock()
	if current := h.flights[key]; current != nil {
		delete(h.flights, key)
		close(current.done)
	}
	h.flightsMu.Unlock()
}

func (h *Handler) fetchAndServe(w http.ResponseWriter, request *http.Request, next caddyhttp.Handler, baseRaw, baseKey string, stale *http.Response, metadata simplefs.LookupMetadata) error {
	originRequest := request
	if _, ranged := cacherange.FromContext(request.Context()); ranged {
		originRequest = request.Clone(request.Context())
		originRequest.Header = request.Header.Clone()
		originRequest.Header.Del("Range")
		originRequest.Header.Del("If-Range")
	}
	if stale != nil {
		originRequest = originRequest.Clone(originRequest.Context())
		originRequest.Header = originRequest.Header.Clone()
		clearClientPreconditions(originRequest.Header)
		if etag := stale.Header.Get("ETag"); etag != "" {
			originRequest.Header.Set("If-None-Match", etag)
		} else if modified := stale.Header.Get("Last-Modified"); modified != "" {
			originRequest.Header.Set("If-Modified-Since", modified)
		}
	}
	captured, captureErr := newCapturedResponse(h.Path, w)
	if captureErr != nil {
		if stale != nil {
			_ = stale.Body.Close()
		}
		return next.ServeHTTP(w, request)
	}
	defer captured.Close()
	captured.configureCapture(h, baseRaw)
	captured.clientRequest = request
	_, ranged := cacherange.FromContext(request.Context())
	if stale == nil && !ranged {
		captured.enableStreaming(func(header http.Header, status int) {
			h.prepareResponse(header, status)
			size := declaredResponseSize(header)
			varied, varyOK := h.variedHeaders(request, header)
			cacheable := h.cacheable(request, status, header, size) && varyOK
			if cacheable {
				h.setResultHeaders(header, "MISS", baseRaw, h.ttl(status))
			} else {
				h.setResultHeaders(header, "BYPASS", baseRaw, 0)
			}
			if conditional := httpconditional.Status(request, &http.Response{StatusCode: status, Header: header}); conditional != 0 {
				captured.responseStatus = conditional
				captured.suppressBody = true
				header.Del("Content-Length")
				header.Del("Content-Range")
				captured.discardCapture()
				return
			}
			if cacheable && originRequest.Method != http.MethodHead && status != http.StatusNoContent &&
				size > 0 && !hasDeclaredTrailer(header) {
				captured.startEncode(h, request, header, status, size, baseKey, varied)
			} else if !cacheable {
				captured.discardCapture()
			}
		})
	}
	err := callNext(captured, originRequest, next)
	status := captured.Status()
	incomplete := responseIncomplete(originRequest.Method, status, captured.Header(), captured.Size())
	if captured.encode != nil {
		return h.finishStreamEncode(w, request, captured, stale, metadata, baseRaw, err, incomplete)
	}
	if err != nil || captured.captureErr != nil || incomplete || staleEligibleStatus(status) {
		if stale != nil && !captured.isStreamed() && withinStaleWindow(metadata.FreshUntil, h.StaleIfErrorTTL) {
			return h.serveCached(w, stale, "STALE", baseRaw, metadata)
		}
		if stale != nil {
			_ = stale.Body.Close()
		}
		// After any 1xx was already flushed to the client, do not retry the
		// full upstream chain — that can emit another 1xx/final response pair.
		if captured.captureErr != nil && !captured.wrote1xx && !captured.isStreamed() {
			return next.ServeHTTP(w, request)
		}
		if captured.isStreamed() {
			captured.forwardTrailers()
			return nil
		}
		if err != nil || incomplete || captured.captureErr != nil {
			writeBadGateway(w)
			return nil
		}
		return captured.WriteResponse(w)
	}
	if status == http.StatusNotModified && stale != nil {
		return h.handleNotModified(w, request, stale, captured.Header(), baseRaw, baseKey)
	}
	if stale != nil {
		_ = stale.Body.Close()
	}
	if captured.discarded {
		if stale != nil {
			// Match the background refresh policy: a transient capacity
			// shortfall must not evict the stale fallback entry. Drop it only
			// when the rejected origin response is itself not cacheable.
			_, varyOK := h.variedHeaders(request, captured.Header())
			if !h.cacheable(request, status, captured.Header(), captured.rejectedSize) || !varyOK {
				h.storage.DeleteEntry(baseKey)
			}
		}
		captured.forwardTrailers()
		return captured.WriteResponse(w)
	}
	h.prepareResponse(captured.Header(), status)
	varied, varyOK := h.variedHeaders(request, captured.Header())
	if !h.cacheable(request, status, captured.Header(), uint64(captured.Size())) || !varyOK {
		if stale != nil {
			h.storage.DeleteEntry(baseKey)
		}
		if !captured.isStreamed() {
			h.setResultHeaders(captured.Header(), "BYPASS", baseRaw, 0)
		}
		captured.forwardTrailers()
		return captured.WriteResponse(w)
	}
	headerBytes, err := serializedHeader(status, h.cacheStorageHeader(captured.Header()), captured.Size(), request.Method)
	if err == nil {
		variedRaw := h.cacheKey(request, varied)
		variedKey := h.storageKey(variedRaw)
		ttl := h.ttl(status)
		if _, err = captured.Seek(0, io.SeekStart); err == nil {
			groups := surrogateGroups(captured.Header(), h.SurrogateKeyHeader)
			err = h.storage.PutReader(baseKey, variedKey, io.MultiReader(bytes.NewReader(headerBytes), captured), uint64(len(headerBytes))+uint64(captured.Size()), groups, varied, captured.Header().Get("ETag"), time.Duration(ttl)*time.Second, purgeKey(request))
		}
	}
	if !captured.isStreamed() {
		h.setResultHeaders(captured.Header(), "MISS", baseRaw, h.ttl(status))
	}
	if _, ranged := cacherange.FromContext(request.Context()); ranged && err == nil {
		fresh, _, storedMetadata := h.storage.LookupEntryFull(baseKey, request)
		if fresh != nil {
			return h.serveCached(w, fresh, "MISS", baseRaw, storedMetadata)
		}
	}
	captured.forwardTrailers()
	return captured.WriteResponse(w)
}

func (h *Handler) finishStreamEncode(w http.ResponseWriter, request *http.Request, captured *capturedResponse, stale *http.Response, metadata simplefs.LookupMetadata, baseRaw string, originErr error, incomplete bool) error {
	status := captured.Status()
	if originErr != nil || incomplete || staleEligibleStatus(status) {
		captured.abandonEncode()
		if stale != nil && withinStaleWindow(metadata.FreshUntil, h.StaleIfErrorTTL) {
			return h.serveCached(w, stale, "STALE", baseRaw, metadata)
		}
		if stale != nil {
			_ = stale.Body.Close()
		}
		captured.forwardTrailers()
		return nil
	}
	if stale != nil {
		_ = stale.Body.Close()
	}
	if !h.cacheable(request, status, captured.Header(), uint64(captured.Size())) {
		captured.abandonEncode()
		captured.forwardTrailers()
		return captured.WriteResponse(w)
	}
	if encodeErr := captured.finishEncode(); encodeErr != nil && !errors.Is(encodeErr, errEncodeDropped) && h.logger != nil {
		h.logger.Warn("cache stream commit failed",
			zap.String("site_id", h.SiteID),
			zap.String("host", request.Host),
			zap.String("path", request.URL.Path),
			zap.Error(encodeErr),
		)
	}
	captured.forwardTrailers()
	return captured.WriteResponse(w)
}

func declaredResponseSize(header http.Header) uint64 {
	value := strings.TrimSpace(header.Get("Content-Length"))
	if value == "" {
		return 0
	}
	size, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0
	}
	return size
}

func (h *Handler) refresh(request *http.Request, next caddyhttp.Handler, baseRaw, baseKey string) {
	lookupRequest := request.Clone(context.Background())
	lookupRequest.Header = request.Header.Clone()
	_, stale, metadata := h.storage.LookupEntryFull(baseKey, lookupRequest)
	applyRevalidatedHeaders(stale, metadata.Headers)
	if stale == nil {
		return
	}
	defer stale.Body.Close()
	originRequest := request.Clone(request.Context())
	originRequest.Header = request.Header.Clone()
	clearClientPreconditions(originRequest.Header)
	originRequest.Header.Del("Range")
	if etag := stale.Header.Get("ETag"); etag != "" {
		originRequest.Header.Set("If-None-Match", etag)
	} else if modified := stale.Header.Get("Last-Modified"); modified != "" {
		originRequest.Header.Set("If-Modified-Since", modified)
	}
	captured, err := newCapturedResponse(h.Path, nil)
	if err != nil {
		return
	}
	defer captured.Close()
	captured.configureCapture(h, baseRaw)
	if err := callNext(captured, originRequest, next); err != nil || captured.captureErr != nil || responseIncomplete(originRequest.Method, captured.Status(), captured.Header(), captured.Size()) || staleEligibleStatus(captured.Status()) {
		if errors.Is(captured.captureErr, errCaptureLimit) {
			_, varyOK := h.variedHeaders(request, captured.Header())
			if !h.cacheable(request, captured.Status(), captured.Header(), captured.rejectedSize) || !varyOK {
				h.storage.DeleteEntry(baseKey)
			}
		}
		return
	}
	if captured.Status() == http.StatusNotModified {
		if h.admitRevalidated(lookupRequest, stale, captured.Header()) {
			_ = h.storage.Refresh(baseKey, lookupRequest, time.Duration(h.ttl(stale.StatusCode))*time.Second, captured.Header())
		} else {
			h.storage.DeleteEntry(baseKey)
		}
		return
	}
	h.prepareResponse(captured.Header(), captured.Status())
	varied, varyOK := h.variedHeaders(request, captured.Header())
	if !h.cacheable(request, captured.Status(), captured.Header(), uint64(captured.Size())) || !varyOK {
		h.storage.DeleteEntry(baseKey)
		return
	}
	headerBytes, err := serializedHeader(captured.Status(), h.cacheStorageHeader(captured.Header()), captured.Size(), request.Method)
	if err == nil {
		if _, err = captured.Seek(0, io.SeekStart); err == nil {
			_ = h.storage.PutReader(baseKey, h.storageKey(h.cacheKey(request, varied)), io.MultiReader(bytes.NewReader(headerBytes), captured), uint64(len(headerBytes))+uint64(captured.Size()), surrogateGroups(captured.Header(), h.SurrogateKeyHeader), varied, captured.Header().Get("ETag"), time.Duration(h.ttl(captured.Status()))*time.Second, purgeKey(request))
		}
	}
}

func (h *Handler) handleNotModified(w http.ResponseWriter, request *http.Request, stale *http.Response, update http.Header, baseRaw, baseKey string) error {
	admissible := h.admitRevalidated(request, stale, update)
	merge304Headers(stale.Header, update)
	h.prepareResponse(stale.Header, stale.StatusCode)
	ttl := h.ttl(stale.StatusCode)
	result := "HIT"
	if admissible {
		_ = h.storage.Refresh(baseKey, request, time.Duration(ttl)*time.Second, update)
	} else {
		// The origin tightened its caching policy or changed Vary; drop the
		// stored entry so later requests revalidate or refetch instead of
		// sharing content under stale rules.
		h.storage.DeleteEntry(baseKey)
		// The 304 validated this body for the current request. STALE records
		// its reuse after eviction, so freshness-based stale metrics may overcount.
		result = "STALE"
	}
	now := time.Now()
	return h.serveCached(w, stale, result, baseRaw, simplefs.LookupMetadata{StoredAt: now, FreshUntil: now.Add(time.Duration(ttl) * time.Second)})
}

// admitRevalidated reports whether an entry revalidated with a 304 may stay in
// shared storage: the merged response headers must remain shareable and the
// response's Vary must not change the variant index. stale.Header must not yet
// have update merged into it.
func (h *Handler) admitRevalidated(request *http.Request, stale *http.Response, update http.Header) bool {
	merged := stale.Header.Clone()
	merge304Headers(merged, update)
	// A 304 preserves the already-admitted body; an unknown ContentLength
	// is treated as zero instead of rereading the body to measure it.
	if !h.cacheable(request, stale.StatusCode, merged, uint64(max(stale.ContentLength, 0))) {
		return false
	}
	oldVaried, oldOK := h.variedHeaders(request, stale.Header)
	newVaried, newOK := h.variedHeaders(request, merged)
	if !oldOK || !newOK {
		return false
	}
	return varyNamesEqual(oldVaried, newVaried)
}

func varyNamesEqual(a, b http.Header) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if _, ok := b[name]; !ok {
			return false
		}
	}
	return true
}

func (h *Handler) serveDirectCached(w http.ResponseWriter, request *http.Request, direct simplefs.DirectEntry, key string) error {
	status := direct.StatusCode
	body := direct.Body
	suppressBody := false

	wHeader := w.Header()
	simplefs.CopyHeaderPairs(wHeader, direct.HeaderPairs)
	if request != nil && request.Method == http.MethodHead {
		wHeader.Del("X-Goveto-Cache-Method")
	}

	if condStatus := httpconditional.StatusHeader(request, status, direct.Header); condStatus != 0 {
		status = condStatus
		wHeader.Del("Content-Length")
		wHeader.Del("Content-Range")
		suppressBody = true
	} else if request != nil && request.Method != http.MethodHead {
		if spec, ranged := cacherange.FromContext(request.Context()); ranged && httpconditional.RangeAllowed(request, direct.Header) {
			total := uint64(len(body))
			if total > 0 {
				start := spec.Start
				end := spec.End
				if spec.SuffixLength > 0 {
					if spec.SuffixLength >= total {
						start = 0
					} else {
						start = total - spec.SuffixLength
					}
					end = total - 1
				}
				if start >= total {
					status = http.StatusRequestedRangeNotSatisfiable
					wHeader["Accept-Ranges"] = acceptRangesBytes
					wHeader.Set("Content-Range", "bytes */"+strconv.FormatUint(total, 10))
					wHeader["Content-Length"] = contentLengthZero
					suppressBody = true
				} else {
					end = min(end, total-1)
					length := end - start + 1
					body = body[start : end+1]
					status = http.StatusPartialContent
					wHeader["Accept-Ranges"] = acceptRangesBytes
					wHeader.Set("Content-Range", formatContentRange(start, end, total))
					wHeader.Set("Content-Length", strconv.FormatUint(length, 10))
				}
			}
		}
	}

	if h.SurrogateKeyHeader != "" && !strings.EqualFold(h.SurrogateKeyHeader, "Surrogate-Key") {
		wHeader.Del("Surrogate-Key")
	}
	ttl := 0
	if !direct.Metadata.FreshUntil.IsZero() {
		ttl = max(0, int(direct.Metadata.FreshUntil.Sub(direct.Now).Seconds()))
	} else {
		ttl = cacheStatusTTL(direct.Header.Get("Cache-Control"))
	}
	if h.Age && !direct.Metadata.StoredAt.IsZero() {
		age := max(0, int64(direct.Now.Sub(direct.Metadata.StoredAt)/time.Second))
		if age == 0 {
			wHeader["Age"] = headerZero
		} else {
			wHeader.Set("Age", strconv.FormatInt(age, 10))
		}
	}
	h.setResultHeaders(wHeader, "HIT", key, ttl)
	w.WriteHeader(status)
	if suppressBody || status == http.StatusNotModified || status == http.StatusPreconditionFailed || (request != nil && request.Method == http.MethodHead) {
		return nil
	}
	if len(body) > 0 {
		_, err := w.Write(body)
		return err
	}
	return nil
}

var (
	acceptRangesBytes = []string{"bytes"}[:1:1]
	contentLengthZero = []string{"0"}[:1:1]
	headerZero        = []string{"0"}[:1:1]
	xCacheHit         = []string{"HIT"}[:1:1]
	xCacheMiss        = []string{"MISS"}[:1:1]
	xCacheStale       = []string{"STALE"}[:1:1]
	xCacheBypass      = []string{"BYPASS"}[:1:1]
)

func formatContentRange(start, end, total uint64) string {
	var stack [64]byte
	buf := append(stack[:0], "bytes "...)
	buf = strconv.AppendUint(buf, start, 10)
	buf = append(buf, '-')
	buf = strconv.AppendUint(buf, end, 10)
	buf = append(buf, '/')
	buf = strconv.AppendUint(buf, total, 10)
	return string(buf)
}

func (h *Handler) serveCached(w http.ResponseWriter, response *http.Response, result, key string, metadata ...simplefs.LookupMetadata) error {
	defer response.Body.Close()
	if status := httpconditional.Status(response.Request, response); status != 0 {
		response.StatusCode = status
		response.Header.Del("Content-Length")
		response.Header.Del("Content-Range")
	} else if response.Request != nil && response.Request.Method != http.MethodHead {
		if spec, ranged := cacherange.FromContext(response.Request.Context()); ranged && httpconditional.RangeAllowed(response.Request, response.Header) {
			if err := simplefs.ApplyRange(response, spec); err != nil {
				return err
			}
		}
	}
	header := response.Header
	if h.SurrogateKeyHeader != "" && !strings.EqualFold(h.SurrogateKeyHeader, "Surrogate-Key") {
		header.Del("Surrogate-Key")
	}
	ttl := 0
	hasFreshUntil := len(metadata) > 0 && !metadata[0].FreshUntil.IsZero()
	if hasFreshUntil {
		ttl = max(0, int(time.Until(metadata[0].FreshUntil).Seconds()))
	} else {
		ttl = cacheStatusTTL(response.Header.Get("Cache-Control"))
	}
	if len(metadata) > 0 && h.Age && !metadata[0].StoredAt.IsZero() {
		header.Set("Age", strconv.FormatInt(max(0, int64(time.Since(metadata[0].StoredAt)/time.Second)), 10))
	}
	h.setResultHeaders(header, result, key, ttl)
	transferHeader(w.Header(), header)
	w.WriteHeader(response.StatusCode)
	if response.StatusCode == http.StatusNotModified || response.StatusCode == http.StatusPreconditionFailed || (response.Request != nil && response.Request.Method == http.MethodHead) {
		return nil
	}
	if response.Body != http.NoBody {
		_, err := io.Copy(w, response.Body)
		return err
	}
	return nil
}

func (h *Handler) cacheable(request *http.Request, status int, header http.Header, size uint64) bool {
	if _, ok := cacheableStatus[status]; !ok || status == http.StatusNotModified {
		return false
	}
	if h.ttl(status) <= 0 || (h.MaxBodyBytes > 0 && size > h.MaxBodyBytes) || header.Get("Set-Cookie") != "" {
		return false
	}
	control := strings.Join(header.Values("Cache-Control"), ",")
	return !hasDirective(control, "private") && !hasDirective(control, "no-store") && !hasDirective(control, "no-cache") &&
		!hasDirective(control, "must-revalidate") && !hasDirective(control, "proxy-revalidate")
}

func (h *Handler) prepareResponse(header http.Header, status int) {
	header.Del("Age")
	header.Del("Date")
	header.Del("Cache-Status")
	header.Del("X-Cache")
	header.Del("X-Goveto-Origin-Content-Length")
	header.Del("X-Goveto-Origin-Method")
	header.Del("X-Goveto-Cache-Method")
	if header.Get("Set-Cookie") != "" || matchesConfigured(strings.Join(header.Values("Cache-Control"), ","), h.BypassCacheControl) {
		header.Set("Cache-Control", "private, no-store")
		return
	}
	ttl := h.ttl(status)
	control := strings.Join(header.Values("Cache-Control"), ",")
	if ttl <= 0 || hasDirective(control, "private") || hasDirective(control, "no-store") || hasDirective(control, "no-cache") || hasDirective(control, "must-revalidate") || hasDirective(control, "proxy-revalidate") {
		return
	}
	if strings.TrimSpace(control) == "" {
		control = "public"
	}
	control = replaceDirective(control, "s-maxage", strconv.Itoa(ttl))
	if h.OverrideClientTTL {
		control = replaceDirective(control, "max-age", strconv.Itoa(h.ClientTTL))
	} else if !hasDirective(control, "max-age") {
		control = replaceDirective(control, "max-age", strconv.Itoa(ttl))
	}
	if h.StaleWhileRevalidateTTL > 0 && !hasDirective(control, "stale-while-revalidate") {
		control += ", stale-while-revalidate=" + strconv.Itoa(h.StaleWhileRevalidateTTL)
	}
	if h.StaleIfErrorTTL > 0 && !hasDirective(control, "stale-if-error") {
		control += ", stale-if-error=" + strconv.Itoa(h.StaleIfErrorTTL)
	}
	header.Set("Cache-Control", control)
}

func (h *Handler) cacheStorageHeader(header http.Header) http.Header {
	if h.SurrogateKeyHeader == "" || strings.EqualFold(h.SurrogateKeyHeader, "Surrogate-Key") {
		return header
	}
	stored := header.Clone()
	if values := header.Values(h.SurrogateKeyHeader); len(values) > 0 {
		stored["Surrogate-Key"] = append([]string(nil), values...)
	} else {
		stored.Del("Surrogate-Key")
	}
	return stored
}

func (h *Handler) ttl(status int) int {
	if h.statusTTL != nil {
		if configured, ok := h.statusTTL[status]; ok {
			return configured
		}
		return h.DefaultTTL
	}
	if len(h.StatusTTL) > 0 {
		if configured, ok := h.StatusTTL[strconv.Itoa(status)]; ok {
			return configured
		}
	}
	return h.DefaultTTL
}

func (h *Handler) variedHeaders(request *http.Request, response http.Header) (http.Header, bool) {
	names := make(map[string]struct{}, len(h.KeyHeaders)+2)
	for _, name := range h.KeyHeaders {
		name = http.CanonicalHeaderKey(strings.TrimSpace(name))
		if name != "" && !strings.EqualFold(name, "Accept-Encoding") {
			names[name] = struct{}{}
		}
	}
	for _, value := range response.Values("Vary") {
		for _, name := range strings.Split(value, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if name == "*" {
				return nil, false
			}
			if name != "" && !strings.EqualFold(name, "Accept-Encoding") {
				names[name] = struct{}{}
			}
		}
	}
	result := make(http.Header, len(names))
	for name := range names {
		result[name] = append([]string(nil), request.Header.Values(name)...)
	}
	return result, true
}

func (h *Handler) baseKeys(request *http.Request) (baseRaw, baseKey string) {
	var stack [256]byte
	buf := h.appendCacheKey(stack[:0], request, nil)
	if !h.HashKey {
		s := string(buf)
		return s, s
	}
	sum := sha256.Sum256(buf)
	var hexBuf [sha256.Size * 2]byte
	hex.Encode(hexBuf[:], sum[:])
	baseKey = string(hexBuf[:])
	if h.Debug && !h.HideKey {
		return string(buf), baseKey
	}
	return baseKey, baseKey
}

func (h *Handler) cacheKey(request *http.Request, varied http.Header) string {
	var stack [256]byte
	return string(h.appendCacheKey(stack[:0], request, varied))
}

func (h *Handler) appendCacheKey(buf []byte, request *http.Request, varied http.Header) []byte {
	buf = appendFieldBytes(buf, "site", h.SiteID)
	if h.KeyNamespace != "" {
		// The in-key field name "origin-route" predates the key_namespace
		// config name; both denote the same namespace token. Keep the wire
		// name stable so existing cache entries remain addressable.
		buf = appendFieldBytes(buf, "origin-route", h.KeyNamespace)
	}
	for _, part := range h.KeyParts {
		switch part {
		case policy.CacheKeyPartMethod:
			buf = appendFieldBytes(buf, "method", request.Method)
		case policy.CacheKeyPartScheme:
			scheme := request.URL.Scheme
			if scheme == "" {
				if request.TLS != nil {
					scheme = "https"
				} else {
					scheme = "http"
				}
			}
			buf = appendFieldBytes(buf, "scheme", scheme)
		case policy.CacheKeyPartHost:
			buf = appendFieldBytes(buf, "host", lowerASCIIFast(request.Host))
		case policy.CacheKeyPartPath:
			buf = appendFieldBytes(buf, "path", request.URL.EscapedPath())
		case policy.CacheKeyPartQuery:
			query := request.URL.RawQuery
			if h.KeyQueryNormalize || len(h.KeyQueryInclude) > 0 || len(h.KeyQueryExclude) > 0 {
				query = h.normalizeQueryFast(query)
			}
			buf = appendFieldBytes(buf, "query", query)
		}
	}
	if varied == nil {
		if h.canonicalKeyHdrs != nil {
			for _, name := range h.canonicalKeyHdrs {
				buf = appendHeaderFieldCanonical(buf, name, request.Header[name])
			}
		} else {
			for _, name := range h.KeyHeaders {
				if !strings.EqualFold(name, "Accept-Encoding") {
					canonical := http.CanonicalHeaderKey(name)
					buf = appendHeaderFieldCanonical(buf, canonical, request.Header[canonical])
				}
			}
		}
	} else {
		var nameStack [8]string
		names := nameStack[:0]
		if len(varied) > len(nameStack) {
			names = make([]string, 0, len(varied))
		}
		for name := range varied {
			names = append(names, name)
		}
		sortStrings(names)
		for _, name := range names {
			canonical := http.CanonicalHeaderKey(name)
			buf = appendHeaderFieldCanonical(buf, canonical, varied[canonical])
		}
	}
	if len(h.KeyCookies) > 0 {
		cookies := request.Cookies()
		for _, name := range h.KeyCookies {
			buf = appendFieldBytes(buf, "cookie", name)
			count := 0
			for _, cookie := range cookies {
				if cookie.Name == name {
					buf = appendFieldBytes(buf, "value", cookie.Value)
					count++
				}
			}
			buf = appendFieldInt(buf, "count", count)
		}
	}
	return buf
}

func appendFieldBytes(buf []byte, name, value string) []byte {
	buf = strconv.AppendInt(buf, int64(len(name)), 10)
	buf = append(buf, ':')
	buf = append(buf, name...)
	buf = strconv.AppendInt(buf, int64(len(value)), 10)
	buf = append(buf, ':')
	buf = append(buf, value...)
	return buf
}

func appendFieldInt(buf []byte, name string, value int) []byte {
	buf = strconv.AppendInt(buf, int64(len(name)), 10)
	buf = append(buf, ':')
	buf = append(buf, name...)
	var numStack [20]byte
	num := strconv.AppendInt(numStack[:0], int64(value), 10)
	buf = strconv.AppendInt(buf, int64(len(num)), 10)
	buf = append(buf, ':')
	buf = append(buf, num...)
	return buf
}

func appendHeaderFieldCanonical(buf []byte, canonicalName string, values []string) []byte {
	buf = appendFieldBytes(buf, "header", canonicalName)
	for _, value := range values {
		buf = appendFieldBytes(buf, "value", value)
	}
	return appendFieldInt(buf, "count", len(values))
}

func lowerASCIIFast(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 0x80 {
			return strings.ToLower(s)
		}
	}
	return s
}

func (h *Handler) normalizeQueryFast(raw string) string {
	if raw == "" {
		return ""
	}
	include := h.lowerQueryInclude
	if include == nil && len(h.KeyQueryInclude) > 0 {
		include = make([]string, len(h.KeyQueryInclude))
		for i, name := range h.KeyQueryInclude {
			include[i] = strings.ToLower(name)
		}
	}
	exclude := h.lowerQueryExclude
	if exclude == nil && len(h.KeyQueryExclude) > 0 {
		exclude = make([]string, len(h.KeyQueryExclude))
		for i, name := range h.KeyQueryExclude {
			exclude[i] = strings.ToLower(name)
		}
	}
	return normalizeQueryPrelowered(raw, h.KeyQueryNormalize, include, exclude)
}

// normalizeQuery canonicalizes the query component of a cache key. Sorting
// collapses reordered parameters (?b=2&a=1 ?a=1&b=2) into one entry, and
// include/exclude lists drop tracking parameters (utm_*) and similar noise.
// The include/exclude match is case-insensitive and honors a trailing "*"
// prefix wildcard.
func normalizeQuery(raw string, sorted bool, include, exclude []string) string {
	if !sorted && len(include) == 0 && len(exclude) == 0 {
		return raw
	}
	var includePatterns, excludePatterns []string
	if len(include) > 0 {
		includePatterns = make([]string, len(include))
		for i, name := range include {
			includePatterns[i] = strings.ToLower(name)
		}
	}
	if len(exclude) > 0 {
		excludePatterns = make([]string, len(exclude))
		for i, name := range exclude {
			excludePatterns[i] = strings.ToLower(name)
		}
	}
	return normalizeQueryPrelowered(raw, sorted, includePatterns, excludePatterns)
}

func normalizeQueryPrelowered(raw string, sorted bool, includePatterns, excludePatterns []string) string {
	if !sorted && len(includePatterns) == 0 && len(excludePatterns) == 0 {
		return raw
	}
	pairs := parseQueryPairs(raw)
	if len(includePatterns) > 0 || len(excludePatterns) > 0 {
		kept := pairs[:0]
		for _, pair := range pairs {
			lower := lowerASCIIFast(pair.key)
			if len(includePatterns) > 0 {
				if !matchAnyParam(lower, includePatterns) {
					continue
				}
			} else if matchAnyParam(lower, excludePatterns) {
				continue
			}
			kept = append(kept, pair)
		}
		pairs = kept
	}
	if !sorted {
		var builder strings.Builder
		for i, pair := range pairs {
			if i > 0 {
				builder.WriteByte('&')
			}
			builder.WriteString(url.QueryEscape(pair.key))
			builder.WriteByte('=')
			builder.WriteString(url.QueryEscape(pair.value))
		}
		return builder.String()
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].key < pairs[j].key
	})
	values := make(url.Values, len(pairs))
	for _, pair := range pairs {
		values[pair.key] = append(values[pair.key], pair.value)
	}
	return values.Encode()
}

type queryPair struct {
	key   string
	value string
}

func parseQueryPairs(raw string) []queryPair {
	if raw == "" {
		return nil
	}
	pairs := make([]queryPair, 0, strings.Count(raw, "&")+1)
	for raw != "" {
		element := raw
		if i := strings.IndexByte(raw, '&'); i >= 0 {
			element = raw[:i]
			raw = raw[i+1:]
		} else {
			raw = ""
		}
		if element == "" {
			continue
		}
		key := element
		value := ""
		if i := strings.IndexByte(element, '='); i >= 0 {
			key = element[:i]
			value = element[i+1:]
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		}
		pairs = append(pairs, queryPair{key: key, value: value})
	}
	return pairs
}

func matchAnyParam(name string, patterns []string) bool {
	for _, pattern := range patterns {
		if strings.HasSuffix(pattern, "*") {
			if strings.HasPrefix(name, strings.TrimSuffix(pattern, "*")) {
				return true
			}
		} else if name == pattern {
			return true
		}
	}
	return false
}

// purgeKey intentionally omits the site ID and key namespace that cacheKey
// embeds: purging by URL is meant to invalidate that URL across every
// namespace and variant stored under it, not just one namespaced entry.
func purgeKey(request *http.Request) string {
	scheme := request.URL.Scheme
	if scheme == "" {
		if request.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return request.Method + "-" + scheme + "-" + strings.ToLower(request.Host) + "-" + request.URL.RequestURI()
}

func (h *Handler) storageKey(raw string) string {
	if !h.HashKey {
		return raw
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (h *Handler) setResultHeaders(header http.Header, result, key string, ttl int) {
	if h.Debug {
		status := "Goveto; " + strings.ToLower(result)
		if ttl >= 0 {
			status += "; ttl=" + strconv.Itoa(ttl)
		}
		if !h.HideKey {
			exposed := key
			if h.HashKey {
				exposed = h.storageKey(key)
			}
			status += "; key=\"" + strings.ReplaceAll(exposed, "\"", "\\\"") + "\""
		}
		header.Set("Cache-Status", status)
	} else {
		delete(header, "Cache-Status")
	}
	if h.XCache {
		switch result {
		case "HIT":
			header["X-Cache"] = xCacheHit
		case "MISS":
			header["X-Cache"] = xCacheMiss
		case "STALE":
			header["X-Cache"] = xCacheStale
		case "BYPASS":
			header["X-Cache"] = xCacheBypass
		default:
			header.Set("X-Cache", result)
		}
	} else {
		delete(header, "X-Cache")
	}
	if h.Age && (result == "HIT" || result == "STALE") {
		if len(header["Age"]) == 0 || header["Age"][0] == "" {
			header["Age"] = headerZero
		}
	} else {
		delete(header, "Age")
	}
}

func serializedHeader(status int, header http.Header, bodySize int64, method string) ([]byte, error) {
	header = header.Clone()
	header.Del("Transfer-Encoding")
	contentLength := bodySize
	if method == http.MethodHead {
		header.Set("X-Goveto-Cache-Method", http.MethodHead)
		if declared, err := strconv.ParseInt(header.Get("Content-Length"), 10, 64); err == nil {
			contentLength = declared
		}
	}
	if method != http.MethodHead && status != http.StatusNoContent && status != http.StatusNotModified {
		header.Set("Content-Length", strconv.FormatInt(bodySize, 10))
	}
	response := &http.Response{
		StatusCode: status, Status: strconv.Itoa(status) + " " + http.StatusText(status), ProtoMajor: 1, ProtoMinor: 1,
		Header: header, Body: http.NoBody, ContentLength: contentLength,
	}
	return httputil.DumpResponse(response, false)
}

func surrogateGroups(header http.Header, configured string) []string {
	if configured == "" {
		configured = "Surrogate-Key"
	}
	return strings.FieldsFunc(strings.Join(header.Values(configured), " "), func(value rune) bool {
		return value == ' ' || value == ',' || value == '\t'
	})
}

func responseIncomplete(method string, status int, header http.Header, actual int64) bool {
	if method == http.MethodHead || status < 200 || status == http.StatusNoContent || status == http.StatusNotModified {
		return false
	}
	expected, err := strconv.ParseInt(header.Get("Content-Length"), 10, 64)
	return err == nil && expected >= 0 && actual != expected
}

func callNext(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			if recoveredErr, ok := recovered.(error); ok && errors.Is(recoveredErr, http.ErrAbortHandler) {
				err = io.ErrUnexpectedEOF
				return
			}
			panic(recovered)
		}
	}()
	return next.ServeHTTP(w, r)
}

func staleEligibleStatus(status int) bool {
	return status == 500 || status == 502 || status == 503 || status == 504
}

func withinStaleWindow(freshUntil time.Time, seconds int) bool {
	return seconds > 0 && !freshUntil.IsZero() && time.Now().Before(freshUntil.Add(time.Duration(seconds)*time.Second))
}

func writeBadGateway(w http.ResponseWriter) {
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Range")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadGateway)
}

// transferHeader moves ownership of source's value slices to the response writer.
func transferHeader(target, source http.Header) {
	clear(target)
	for name, values := range source {
		target[name] = values
	}
}

func merge304Headers(target, update http.Header) {
	for _, name := range []string{"Cache-Control", "Content-Location", "Date", "ETag", "Expires", "Last-Modified", "Vary"} {
		if values, ok := update[name]; ok {
			target[name] = append([]string(nil), values...)
		}
	}
}

func applyRevalidatedHeaders(response *http.Response, update http.Header) {
	if response == nil {
		return
	}
	merge304Headers(response.Header, update)
}

func hasDirective(value, directive string) bool {
	for _, part := range splitCacheControl(value) {
		name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
		if strings.EqualFold(name, directive) {
			return true
		}
	}
	return false
}

func matchesConfigured(value string, configured []string) bool {
	for _, part := range splitCacheControl(value) {
		part = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(part), " ", ""))
		name := strings.SplitN(part, "=", 2)[0]
		for _, candidate := range configured {
			candidate = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(candidate), " ", ""))
			if part == candidate || (!strings.Contains(candidate, "=") && name == candidate) {
				return true
			}
		}
	}
	return false
}

func replaceDirective(value, directive, replacement string) string {
	parts := splitCacheControl(value)
	replaced := false
	kept := parts[:0]
	for _, part := range parts {
		name := strings.TrimSpace(strings.SplitN(part, "=", 2)[0])
		if strings.EqualFold(name, directive) {
			if !replaced {
				kept = append(kept, directive+"="+replacement)
				replaced = true
			}
			continue
		}
		if strings.TrimSpace(part) != "" {
			kept = append(kept, strings.TrimSpace(part))
		}
	}
	if !replaced {
		kept = append(kept, directive+"="+replacement)
	}
	return strings.Join(kept, ", ")
}

func splitCacheControl(value string) []string {
	var result []string
	start := 0
	quoted, escaped := false, false
	for index, current := range value {
		if escaped {
			escaped = false
			continue
		}
		if current == '\\' && quoted {
			escaped = true
			continue
		}
		if current == '"' {
			quoted = !quoted
			continue
		}
		if current == ',' && !quoted {
			result = append(result, value[start:index])
			start = index + 1
		}
	}
	return append(result, value[start:])
}

func cacheStatusTTL(control string) int {
	for _, directive := range []string{"s-maxage", "max-age"} {
		for _, part := range splitCacheControl(control) {
			name, value, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && strings.EqualFold(name, directive) {
				ttl, _ := strconv.Atoi(strings.TrimSpace(value))
				return ttl
			}
		}
	}
	return 0
}

func detachedRequest(request *http.Request) *http.Request {
	ctx := context.WithoutCancel(request.Context())
	if variables, ok := ctx.Value(caddyhttp.VarsCtxKey).(map[string]any); ok {
		isolated := make(map[string]any, len(variables))
		for key, value := range variables {
			isolated[key] = value
		}
		ctx = context.WithValue(ctx, caddyhttp.VarsCtxKey, isolated)
	}
	ctx = context.WithValue(ctx, caddyhttp.ExtraLogFieldsCtxKey, new(caddyhttp.ExtraLogFields))
	clone := request.Clone(ctx)
	clone.Header = request.Header.Clone()
	return clone
}

func sortStrings(values []string) {
	for index := 1; index < len(values); index++ {
		for current := index; current > 0 && values[current] < values[current-1]; current-- {
			values[current], values[current-1] = values[current-1], values[current]
		}
	}
}

type capturedResponse struct {
	clientRequest  *http.Request
	storage        *simplefs.Storage
	limit          uint64
	reserved       uint64
	rejectedSize   uint64
	declaredSize   uint64
	discarded      bool
	bypass         func(http.Header, int)
	releaseSlot    func()
	header         http.Header
	status         int
	responseStatus int
	size           int64
	file           *os.File
	path           string
	downstream     http.ResponseWriter
	wroteHeader    bool
	wrote1xx       bool
	streamed       bool
	suppressBody   bool
	stream         func(http.Header, int)
	captureErr     error
	downstreamErr  error
	encode         *encodeSession
	encodeDone     <-chan struct{}
}

func newCapturedResponse(directory string, downstream http.ResponseWriter) (*capturedResponse, error) {
	select {
	case captureSlots <- struct{}{}:
	default:
		return nil, errCaptureLimit
	}
	release := func() { <-captureSlots }
	file, err := os.CreateTemp(directory, ".goveto-origin-*")
	if err != nil {
		release()
		return nil, err
	}
	if err = file.Chmod(0o640); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		release()
		return nil, err
	}
	return &capturedResponse{header: http.Header{}, file: file, path: file.Name(), downstream: downstream, releaseSlot: release}, nil
}

func (w *capturedResponse) Header() http.Header { return w.header }

func (w *capturedResponse) enableStreaming(prepare func(http.Header, int)) {
	w.stream = prepare
}

func (w *capturedResponse) WriteHeader(status int) {
	if w.wroteHeader {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		w.forwardInformational(status)
		return
	}
	w.wroteHeader = true
	w.status = status
	// Cache the declared length once headers are final so per-chunk Write
	// calls do not re-parse Content-Length on the hot path.
	w.declaredSize = declaredResponseSize(w.header)
	if w.stream != nil && w.downstream != nil {
		w.stream(w.header, status)
		transferHeader(w.downstream.Header(), w.header)
		if w.responseStatus != 0 {
			status = w.responseStatus
		}
		w.downstream.WriteHeader(status)
		w.streamed = true
	}
}

// forwardInformational passes an interim 1xx response through to the real
// client without latching it as the final status. The caller (Caddy's
// reverseproxy Got1xxResponse hook) has already copied the 1xx headers into
// w.header and clears them after WriteHeader returns; the downstream header
// map is cleared here because Go's server does not do that automatically
// after a 1xx WriteHeader.
func (w *capturedResponse) forwardInformational(status int) {
	if w.downstream == nil {
		return
	}
	header := w.downstream.Header()
	for name, values := range w.header {
		header[name] = append([]string(nil), values...)
	}
	w.downstream.WriteHeader(status)
	clear(header)
	w.wrote1xx = true
}

func (w *capturedResponse) Write(value []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.encode != nil {
		if total := uint64(w.size) + uint64(len(value)); (w.limit > 0 && total > w.limit) || total > w.declaredSize {
			// Same once-per-session rejection accounting as dropQueueFull.
			if !w.encode.isDropped() {
				w.storage.RecordStreamEncodeDrop()
			}
			w.encode.drop()
		} else {
			w.encode.tryWrite(value)
		}
		w.size += int64(len(value))
	} else if !w.discarded {
		total := uint64(w.size) + uint64(len(value))
		if (w.limit > 0 && (total > w.limit || w.declaredSize > w.limit)) || !w.reserveCapture(total) {
			w.rejectedSize = max(total, w.declaredSize)
			if err := w.stopCapture(); err != nil {
				return 0, err
			}
		}
		if !w.discarded {
			count, err := w.file.Write(value)
			w.size += int64(count)
			if err != nil {
				w.captureErr = err
				if !w.streamed {
					return count, err
				}
			}
		} else {
			w.size += int64(len(value))
		}
	} else {
		w.size += int64(len(value))
	}
	if w.streamed && !w.suppressBody && w.downstream != nil {
		if _, err := w.downstream.Write(value); err != nil {
			w.downstreamErr = err
		}
	}
	return len(value), nil
}

func (w *capturedResponse) Read(value []byte) (int, error) { return w.file.Read(value) }
func (w *capturedResponse) Seek(offset int64, whence int) (int64, error) {
	return w.file.Seek(offset, whence)
}
func (w *capturedResponse) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	// Do not force the downstream writer to flush. Middleware such as response
	// compression needs to finish transforming the current representation; body
	// chunks are already passed downstream as they arrive.
}
func (w *capturedResponse) Status() int {
	if w.status == 0 {
		return http.StatusOK
	}
	return w.status
}
func (w *capturedResponse) Size() int64      { return w.size }
func (w *capturedResponse) isStreamed() bool { return w.streamed }

func (w *capturedResponse) forwardTrailers() {
	if !w.streamed || w.downstream == nil {
		return
	}
	for _, name := range trailerNames(w.header) {
		if values := w.header.Values(name); len(values) > 0 {
			w.downstream.Header()[http.CanonicalHeaderKey(name)] = append([]string(nil), values...)
		}
	}
	for name, values := range w.header {
		if strings.HasPrefix(name, http.TrailerPrefix) {
			w.downstream.Header()[name] = append([]string(nil), values...)
		}
	}
}

func trailerNames(header http.Header) []string {
	var names []string
	for _, value := range header.Values("Trailer") {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

func (w *capturedResponse) WriteResponse(target http.ResponseWriter) error {
	if w.streamed {
		return w.downstreamErr
	}
	if status := httpconditional.Status(w.clientRequest, &http.Response{StatusCode: w.Status(), Header: w.header}); status != 0 {
		w.header.Del("Content-Length")
		w.header.Del("Content-Range")
		transferHeader(target.Header(), w.header)
		target.WriteHeader(status)
		return nil
	}
	if _, err := w.Seek(0, io.SeekStart); err != nil {
		return err
	}
	transferHeader(target.Header(), w.header)
	target.WriteHeader(w.Status())
	_, err := io.Copy(target, w)
	return err
}

func (w *capturedResponse) Close() error {
	w.abandonEncode()
	if w.encodeDone != nil {
		select {
		case <-w.encodeDone:
		default:
			// A slow encoder may outlive bounded request cleanup. Keep its
			// capacity and concurrency reservation until its file is removed.
			reserved, storage, release, done := w.reserved, w.storage, w.releaseSlot, w.encodeDone
			w.reserved, w.releaseSlot = 0, nil
			go func() {
				<-done
				if storage != nil {
					storage.ReleaseCapture(reserved)
				}
				if release != nil {
					release()
				}
			}()
		}
	}
	w.discardCapture()
	if w.releaseSlot != nil {
		w.releaseSlot()
		w.releaseSlot = nil
	}
	return nil
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
