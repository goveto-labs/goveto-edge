package nodechanges

import (
	"context"
	"sync"
	"time"

	"goveto-edge/internal/dnssync"
)

// Queue keeps one pending change and one grace-period check per cluster. A change
// arriving during reconciliation remains pending for the next pass.
type Queue struct {
	mu      sync.Mutex
	pending map[string]nodeChange
}

func New() *Queue {
	return &Queue{pending: make(map[string]nodeChange)}
}

type nodeChange struct {
	publish, running bool
	recheck          time.Time
}

func (q *Queue) Notify(_ context.Context, id string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	state := q.pending[id]
	state.publish = true
	state.recheck = time.Now().Add(dnssync.NodeDNSOfflineGracePeriod)
	q.pending[id] = state
}

func (q *Queue) take(now time.Time) (string, bool, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for id, state := range q.pending {
		if state.running || (!state.publish && now.Before(state.recheck)) {
			continue
		}
		publish := state.publish
		state.publish = false
		state.running = true
		q.pending[id] = state
		return id, publish, true
	}
	return "", false, false
}

func (q *Queue) finish(id string, published bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	state := q.pending[id]
	if !published && !state.publish {
		delete(q.pending, id)
		return
	}
	state.running = false
	q.pending[id] = state
}

func (q *Queue) Run(ctx context.Context, reconcile func(context.Context, string, bool)) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			id, publish, ok := q.take(now)
			if !ok {
				continue
			}
			work, cancel := context.WithTimeout(ctx, 30*time.Second)
			reconcile(work, id, publish)
			cancel()
			q.finish(id, publish)
		}
	}
}
