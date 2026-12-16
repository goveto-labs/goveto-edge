package simplefs

import (
	"container/list"
	"sync"
)

var nodeHotCache = &hotCache{limit: hotCacheDefaultLimit}

// One lock protects both eviction orders and all hot byte counters.
// Never acquire provider locks while holding mu.
type hotCache struct {
	mu           sync.Mutex
	lru          list.List
	bytes, limit uint64
}

type hotBodyEntry struct {
	data          []byte
	state         *cachedObjectState
	owner         *provider
	global, local *list.Element
}

func (p *provider) setHotLimit(configured limits) {
	p.hot.setLimit(p, computeHotCacheLimit(configured))
}

func (c *hotCache) setLimit(p *provider, limit uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p.hotLimit = limit
	for p.hotBytes > limit {
		c.removeLocked(p.hotLRU.Front().Value.(*hotBodyEntry))
	}
}

func (c *hotCache) get(state *cachedObjectState) *hotBodyEntry {
	entry := state.body.Load()
	if entry == nil {
		return nil
	}
	c.mu.Lock()
	if entry.global != nil {
		c.lru.MoveToBack(entry.global)
		entry.owner.hotLRU.MoveToBack(entry.local)
	}
	c.mu.Unlock()
	// Eviction cannot invalidate a snapshot already held by a reader.
	return entry
}

func (c *hotCache) put(p *provider, state *cachedObjectState, data []byte) {
	size := uint64(len(data))
	c.mu.Lock()
	defer c.mu.Unlock()
	if size == 0 || size > p.hotLimit || size > c.limit || state.body.Load() != nil {
		return
	}
	for p.hotBytes+size > p.hotLimit {
		c.removeLocked(p.hotLRU.Front().Value.(*hotBodyEntry))
	}
	for c.bytes+size > c.limit {
		c.removeLocked(c.lru.Front().Value.(*hotBodyEntry))
	}
	entry := &hotBodyEntry{data: data, state: state, owner: p}
	entry.global = c.lru.PushBack(entry)
	entry.local = p.hotLRU.PushBack(entry)
	c.bytes += size
	p.hotBytes += size
	state.body.Store(entry)
}

func (c *hotCache) removeLocked(entry *hotBodyEntry) {
	p := entry.owner
	c.lru.Remove(entry.global)
	p.hotLRU.Remove(entry.local)
	entry.global, entry.local = nil, nil
	size := uint64(len(entry.data))
	c.bytes -= size
	p.hotBytes -= size
	entry.state.body.Store(nil)
}

func (c *hotCache) evict(state *cachedObjectState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry := state.body.Load(); entry != nil {
		c.removeLocked(entry)
	}
}

func (c *hotCache) clear(p *provider) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for p.hotLRU.Len() > 0 {
		c.removeLocked(p.hotLRU.Front().Value.(*hotBodyEntry))
	}
}
