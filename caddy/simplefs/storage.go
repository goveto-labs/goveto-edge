package simplefs

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"go.uber.org/zap"
	core "goveto-edge/internal/cachecore"
	"goveto-edge/internal/cacherange"
)

type Config struct {
	Path                string
	AutoMaxSize         bool
	MaxSizeBytes        uint64
	MaxDiskUsagePercent int
	Stale               time.Duration
}

type Storage struct {
	provider *provider
	once     sync.Once
}

type LookupMetadata struct {
	StoredAt   time.Time
	FreshUntil time.Time
	StaleUntil time.Time
	Headers    http.Header
	StorageKey string
}

// DirectEntry holds an immutable snapshot of a verified hot cache hit so the
// HTTP handler can serve it directly without allocating an intermediate
// *http.Response, cloned header map, or streaming body reader.
type DirectEntry struct {
	StatusCode        int
	headerPairs       []headerPair
	headerValuesCount int
	ContentLength     int64
	Body              []byte
	Metadata          LookupMetadata
	Now               time.Time
}

// CopyHeaderTo gives middleware its own writable header values.
func (e DirectEntry) CopyHeaderTo(target http.Header) {
	clear(target)
	copyHeaderPairs(target, e.headerPairs, e.headerValuesCount)
}

var providerLifecycle sync.Mutex

func Acquire(config Config, logger *zap.SugaredLogger) (*Storage, error) {
	path, err := filepath.Abs(filepath.Clean(config.Path))
	if err != nil {
		return nil, err
	}
	providerLifecycle.Lock()
	defer providerLifecycle.Unlock()
	if value, ok := providers.Load(path); ok {
		p := value.(*provider)
		p.capacityMu.Lock()
		p.limits = limits{
			auto:                config.AutoMaxSize,
			maxBytes:            config.MaxSizeBytes,
			maxDiskUsagePercent: normalizePercent(config.MaxDiskUsagePercent),
		}
		if config.MaxDiskUsagePercent == 0 {
			p.limits.maxDiskUsagePercent = 80
		}
		p.stale = config.Stale
		p.refs++
		updatedLimits := p.limits
		p.capacityMu.Unlock()
		p.setHotLimit(updatedLimits)
		return &Storage{provider: p}, nil
	}
	p, err := newProvider(core.Config{
		Path: path, AutoMaxSize: config.AutoMaxSize, MaxSizeBytes: config.MaxSizeBytes,
		MaxDiskUsagePercent: config.MaxDiskUsagePercent,
	}, logger, config.Stale)
	if err != nil {
		return nil, err
	}
	p.refs = 1
	providers.Store(path, p)
	return &Storage{provider: p}, nil
}

func (s *Storage) Close() error {
	if s == nil || s.provider == nil {
		return nil
	}
	var result error
	s.once.Do(func() {
		providerLifecycle.Lock()
		defer providerLifecycle.Unlock()
		p := s.provider
		p.capacityMu.Lock()
		p.refs--
		last := p.refs == 0
		p.capacityMu.Unlock()
		if !last {
			return
		}
		p.operationMu.Lock()
		p.drain()
		p.hot.setLimit(p, 0)
		p.closeIndex()
		p.operationMu.Unlock()
		providers.Delete(p.path)
	})
	return result
}

func (s *Storage) Lookup(key string, request *http.Request) (fresh, stale *http.Response) {
	validator := &core.Revalidator{Matched: true}
	return s.provider.GetMultiLevel(key, request, validator)
}

func (s *Storage) LookupEntry(key string, request *http.Request) (fresh, stale *http.Response, metadata LookupMetadata) {
	validator := &core.Revalidator{Matched: true}
	fresh, stale, index, storageKey := s.provider.getMultiLevel(key, request, validator)
	if index != nil {
		metadata.StoredAt = index.StoredAt
		metadata.FreshUntil = index.GetFreshTime()
		metadata.StaleUntil = index.GetStaleTime()
		metadata.Headers = index.Revalidated.Clone()
		metadata.StorageKey = storageKey
	}
	return fresh, stale, metadata
}

// LookupDirectFreshBytes attempts a zero-syscall, zero-key-alloc
// lookup for a verified hot fresh cache entry. When it returns ok=false,
// callers should fall back to LookupEntryFull.
func (s *Storage) LookupDirectFreshBytes(key []byte, request *http.Request) (DirectEntry, bool) {
	return s.provider.lookupDirectFreshBytes(key, request)
}

// LookupEntryFull leaves range selection to the handler after revalidation
// and client preconditions have been evaluated.
func (s *Storage) LookupEntryFull(key string, request *http.Request) (fresh, stale *http.Response, metadata LookupMetadata) {
	lookup := request
	if _, ranged := cacherange.FromContext(request.Context()); ranged {
		lookup = request.WithContext(cacherange.WithoutRange(request.Context()))
	}
	fresh, stale, metadata = s.LookupEntry(key, lookup)
	if lookup != request {
		if fresh != nil {
			fresh.Request = request
		}
		if stale != nil {
			stale.Request = request
		}
	}
	return
}

func ApplyRange(response *http.Response, requested cacherange.Spec) error {
	return applyCachedRange(response, requested)
}

func (s *Storage) Put(baseKey, variedKey string, response []byte, varied http.Header, etag string, ttl time.Duration, realKey string) error {
	if s == nil || s.provider == nil {
		return errors.New("cache storage is closed")
	}
	return s.provider.SetMultiLevel(baseKey, variedKey, response, varied, etag, ttl, realKey)
}

func (s *Storage) PutReader(baseKey, variedKey string, source io.Reader, size uint64, groups []string, varied http.Header, etag string, ttl time.Duration, realKey string) error {
	if s == nil || s.provider == nil {
		return errors.New("cache storage is closed")
	}
	return s.provider.SetMultiLevelStream(baseKey, variedKey, source, size, groups, varied, etag, ttl, realKey)
}

func (s *Storage) RecordStreamEncodeDrop() {
	if s == nil || s.provider == nil {
		return
	}
	// Stream drops are rejected cache writes and feed the aggregate
	// WRITE_REJECTED alert. queueRejections only counts batch queue saturation.
	s.provider.streamEncodeDrops.Add(1)
	s.provider.rejections.Add(1)
}

// ReserveCapture accounts temporary origin bytes against the same provider
// budget as committed objects. It never evicts objects to buffer a response.
// Held reservations gate admission here — and only here — so concurrent
// captures cannot oversubscribe capacity, while normal cache writes
// (capacityAvailable) are never rejected by reserved-but-unwritten bytes.
// Admission runs on the per-chunk write hot path, so the disk usage snapshot
// is reused within captureUsageTTL instead of statfs-ing every call.
func (s *Storage) ReserveCapture(bytes uint64) bool {
	if s == nil || s.provider == nil {
		return false
	}
	p := s.provider
	p.capacityMu.Lock()
	defer p.capacityMu.Unlock()
	usage, err := p.captureDiskUsageLocked()
	if err != nil {
		p.captureRejections.Add(1)
		return false
	}
	budget := p.capacityAvailableWithUsage(p.limits, 0, usage)
	accountedFree := budget.accountedAvailable - min(budget.accountedAvailable, budget.accountedUsed)
	physicalFree := budget.physicalAvailable - min(budget.physicalAvailable, budget.physicalUsed)
	accountedFree -= min(accountedFree, p.captureBytes)
	physicalFree -= min(physicalFree, p.captureBytes)
	if bytes > accountedFree || bytes > physicalFree {
		p.captureRejections.Add(1)
		return false
	}
	p.captureBytes += bytes
	return true
}

func (s *Storage) ReleaseCapture(bytes uint64) {
	if s == nil || s.provider == nil {
		return
	}
	p := s.provider
	p.capacityMu.Lock()
	p.captureBytes -= min(p.captureBytes, bytes)
	p.capacityMu.Unlock()
}

func (s *Storage) Refresh(baseKey string, request *http.Request, ttl time.Duration, update http.Header) bool {
	return s != nil && s.provider != nil && s.provider.Refresh(baseKey, request, ttl, update)
}

// DeleteEntry removes the whole multi-level entry for baseKey: the mapping
// record plus every variant body it references.
func (s *Storage) DeleteEntry(baseKey string) {
	if s == nil || s.provider == nil {
		return
	}
	s.provider.DeleteEntry(baseKey)
}

func (s *Storage) Delete(key string) { s.provider.Delete(key) }
