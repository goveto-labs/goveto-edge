package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	liveStreamLength        = 10000
	liveStreamBlockTimeout  = 250 * time.Millisecond
	liveStreamErrorBackoff  = time.Second
	liveStreamReadBatchSize = 256
)

// ErrInvalidLiveCursor marks a malformed Last-Event-ID so HTTP handlers can
// restart the stream from the latest event instead of rejecting the request.
var ErrInvalidLiveCursor = errors.New("invalid live log cursor")

var liveCursorPattern = regexp.MustCompile(`^[0-9]{1,20}-[0-9]{1,20}$`)

type liveStreamClient interface {
	Pipeline() redis.Pipeliner
	XRevRangeN(ctx context.Context, stream, start, stop string, count int64) *redis.XMessageSliceCmd
	XRangeN(ctx context.Context, stream, start, stop string, count int64) *redis.XMessageSliceCmd
	XRead(ctx context.Context, a *redis.XReadArgs) *redis.XStreamSliceCmd
}

func liveStreamKey(clusterID string) string { return "goveto:live:" + clusterID }

func (s *Store) publishShared(events []WebRequestLog) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pipe := s.liveRedis.Pipeline()
	expires := map[string]struct{}{}
	for _, event := range events {
		if event.ClusterID == "" {
			continue
		}
		encoded, err := json.Marshal(liveRequestLog(event))
		if err != nil {
			continue
		}
		key := liveStreamKey(event.ClusterID)
		pipe.XAdd(ctx, &redis.XAddArgs{Stream: key, MaxLen: liveStreamLength, Approx: true, Values: map[string]any{"event": string(encoded)}})
		if _, ok := expires[key]; !ok {
			pipe.Expire(ctx, key, 24*time.Hour)
			expires[key] = struct{}{}
		}
	}
	if _, err := pipe.Exec(ctx); err != nil {
		slog.Warn("live log delivery unavailable; durable logs remain queryable", "error", err)
	}
}

// SubscribeFrom replays retained events after a cluster-scoped SSE cursor and
// multiplexes live tailing onto a single shared Redis stream reader so many
// concurrent SSE subscribers cannot exhaust the Redis connection pool.
func (s *Store) SubscribeFrom(ctx context.Context, filter LiveFilter, buffer int, cursor string) (<-chan LiveRequestLog, error) {
	if cursor != "" && !liveCursorPattern.MatchString(cursor) {
		return nil, ErrInvalidLiveCursor
	}
	if s.liveRedis == nil || s.liveHub == nil {
		return s.live.Subscribe(ctx, filter, buffer), nil
	}
	if filter.ClusterID == "" {
		return nil, errors.New("live log cluster is required")
	}
	return s.liveHub.subscribe(ctx, filter, buffer, cursor)
}

type sharedLiveSubscriber struct {
	id         uint64
	filter     LiveFilter
	minCursor  string
	ch         chan LiveRequestLog
	gapPending bool
	stopCancel func() bool
}

func (sub *sharedLiveSubscriber) trySend(event LiveRequestLog) {
	if event.Gap {
		select {
		case sub.ch <- event:
			sub.gapPending = false
		default:
			sub.gapPending = true
		}
		return
	}
	if sub.gapPending {
		select {
		case sub.ch <- LiveRequestLog{Gap: true}:
			sub.gapPending = false
		default:
			return
		}
	}
	select {
	case sub.ch <- event:
	default:
		sub.gapPending = true
	}
}

type clusterStreamState struct {
	key         string
	cursor      string
	subscribers map[uint64]*sharedLiveSubscriber
}

// liveStreamHub multiplexes all active cluster subscribers onto a single
// background XREAD BLOCK loop. When no subscribers are active, no Redis
// connections are held.
type liveStreamHub struct {
	redis        liveStreamClient
	queryTimeout time.Duration
	blockTimeout time.Duration
	errorBackoff time.Duration

	ctx       context.Context
	cancel    context.CancelFunc
	wakeCh    chan struct{}
	runDone   chan struct{}
	closeOnce sync.Once

	mu       sync.Mutex
	nextID   uint64
	started  bool
	closed   bool
	clusters map[string]*clusterStreamState
}

func newLiveStreamHub(client liveStreamClient, queryTimeout time.Duration) *liveStreamHub {
	ctx, cancel := context.WithCancel(context.Background())
	return &liveStreamHub{
		redis:        client,
		queryTimeout: queryTimeout,
		blockTimeout: liveStreamBlockTimeout,
		errorBackoff: liveStreamErrorBackoff,
		ctx:          ctx,
		cancel:       cancel,
		wakeCh:       make(chan struct{}, 1),
		runDone:      make(chan struct{}),
		clusters:     map[string]*clusterStreamState{},
	}
}

func (h *liveStreamHub) close() {
	h.closeOnce.Do(func() {
		h.cancel()
		var stops []func() bool
		h.mu.Lock()
		h.closed = true
		for _, state := range h.clusters {
			for _, sub := range state.subscribers {
				if sub.stopCancel != nil {
					stops = append(stops, sub.stopCancel)
				}
				close(sub.ch)
			}
		}
		clear(h.clusters)
		started := h.started
		h.mu.Unlock()
		for _, stop := range stops {
			stop()
		}
		if started {
			<-h.runDone
		}
	})
}

func (h *liveStreamHub) subscribe(ctx context.Context, filter LiveFilter, buffer int, cursor string) (<-chan LiveRequestLog, error) {
	if buffer < 1 {
		buffer = 256
	}
	key := liveStreamKey(filter.ClusterID)
	queryCtx, cancel := context.WithTimeout(ctx, h.queryTimeout)
	latest, err := h.redis.XRevRangeN(queryCtx, key, "+", "-", 1).Result()
	cancel()
	if err != nil {
		return nil, err
	}
	latestID := "0-0"
	if len(latest) > 0 {
		latestID = latest[0].ID
	}

	if cursor == "" {
		subID, ch, _, err := h.register(filter, latestID, latestID, buffer)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() {
			h.unsubscribe(filter.ClusterID, subID)
		})
		h.setStopCancel(filter.ClusterID, subID, stop)
		return ch, nil
	}

	subID, liveCh, handoffID, err := h.register(filter, latestID, "", max(buffer, 256))
	if err != nil {
		return nil, err
	}
	out := make(chan LiveRequestLog, buffer)
	replayCtx, cancelReplay := context.WithCancel(ctx)
	stopHubCancel := context.AfterFunc(h.ctx, cancelReplay)
	go func() {
		defer func() {
			stopHubCancel()
			cancelReplay()
			h.unsubscribe(filter.ClusterID, subID)
			close(out)
		}()
		h.replayAndForward(replayCtx, key, filter, cursor, handoffID, liveCh, out)
	}()
	return out, nil
}

func (h *liveStreamHub) register(
	filter LiveFilter,
	initialClusterCursor string,
	minCursor string,
	buffer int,
) (uint64, chan LiveRequestLog, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, nil, "", errors.New("live log stream closed")
	}
	if !h.started {
		h.started = true
		go h.run()
	}
	h.nextID++
	id := h.nextID
	ch := make(chan LiveRequestLog, buffer)
	state, ok := h.clusters[filter.ClusterID]
	if !ok {
		state = &clusterStreamState{
			key:         liveStreamKey(filter.ClusterID),
			cursor:      initialClusterCursor,
			subscribers: map[uint64]*sharedLiveSubscriber{},
		}
		h.clusters[filter.ClusterID] = state
	}
	state.subscribers[id] = &sharedLiveSubscriber{
		id:        id,
		filter:    filter,
		minCursor: minCursor,
		ch:        ch,
	}
	handoffID := state.cursor
	select {
	case h.wakeCh <- struct{}{}:
	default:
	}
	return id, ch, handoffID, nil
}

func (h *liveStreamHub) setStopCancel(clusterID string, id uint64, stop func() bool) {
	h.mu.Lock()
	if state, ok := h.clusters[clusterID]; ok {
		if sub, exists := state.subscribers[id]; exists {
			sub.stopCancel = stop
			h.mu.Unlock()
			return
		}
	}
	h.mu.Unlock()
	stop()
}

func (h *liveStreamHub) unsubscribe(clusterID string, id uint64) {
	var stop func() bool
	h.mu.Lock()
	if state, ok := h.clusters[clusterID]; ok {
		if sub, exists := state.subscribers[id]; exists {
			stop = sub.stopCancel
			delete(state.subscribers, id)
			if len(state.subscribers) == 0 {
				delete(h.clusters, clusterID)
			}
			close(sub.ch)
		}
	}
	h.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (h *liveStreamHub) replayAndForward(
	ctx context.Context,
	key string,
	filter LiveFilter,
	cursor string,
	handoffID string,
	liveCh <-chan LiveRequestLog,
	out chan<- LiveRequestLog,
) {
	emit := func(event LiveRequestLog) bool {
		select {
		case out <- event:
			return true
		case <-ctx.Done():
			return false
		}
	}

	replayStart := "(" + cursor
	lastSentID := cursor
	justEmittedGap := false

	qCtx, qCancel := context.WithTimeout(ctx, h.queryTimeout)
	oldest, err := h.redis.XRangeN(qCtx, key, "-", "+", 1).Result()
	qCancel()
	if err == nil && len(oldest) > 0 && cursorBefore(cursor, oldest[0].ID) {
		if !emit(LiveRequestLog{Gap: true}) {
			return
		}
		replayStart = "-"
		lastSentID = "0-0"
		justEmittedGap = true
	}

	if handoffID != "0-0" && (lastSentID == "0-0" || cursorBefore(lastSentID, handoffID)) {
		for ctx.Err() == nil {
			rCtx, rCancel := context.WithTimeout(ctx, h.queryTimeout)
			msgs, err := h.redis.XRangeN(rCtx, key, replayStart, handoffID, liveStreamReadBatchSize).Result()
			rCancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(h.errorBackoff):
					continue
				}
			}
			if len(msgs) == 0 {
				break
			}
			for _, msg := range msgs {
				lastSentID = msg.ID
				replayStart = "(" + msg.ID
				event, ok := decodeLiveMessage(msg)
				if !ok || !filter.matches(event) {
					continue
				}
				justEmittedGap = false
				if !emit(event) {
					return
				}
			}
			if len(msgs) < liveStreamReadBatchSize || !cursorBefore(lastSentID, handoffID) {
				break
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-liveCh:
			if !ok {
				return
			}
			if event.Gap {
				if justEmittedGap {
					continue
				}
				justEmittedGap = true
				if !emit(event) {
					return
				}
				continue
			}
			if lastSentID != "0-0" && !cursorBefore(lastSentID, event.Cursor) {
				continue
			}
			lastSentID = event.Cursor
			justEmittedGap = false
			if !emit(event) {
				return
			}
		}
	}
}

type streamSnapshot struct {
	args          []string
	keyToCluster  map[string]string
	requestedCurs map[string]string
}

func (h *liveStreamHub) snapshotStreams() streamSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clusters) == 0 {
		return streamSnapshot{}
	}
	keys := make([]string, 0, len(h.clusters))
	cursors := make([]string, 0, len(h.clusters))
	keyToCluster := make(map[string]string, len(h.clusters))
	requestedCurs := make(map[string]string, len(h.clusters))
	for clusterID, state := range h.clusters {
		if len(state.subscribers) == 0 {
			delete(h.clusters, clusterID)
			continue
		}
		keys = append(keys, state.key)
		cursors = append(cursors, state.cursor)
		keyToCluster[state.key] = clusterID
		requestedCurs[clusterID] = state.cursor
	}
	if len(keys) == 0 {
		return streamSnapshot{}
	}
	args := make([]string, 0, len(keys)*2)
	args = append(args, keys...)
	args = append(args, cursors...)
	return streamSnapshot{
		args:          args,
		keyToCluster:  keyToCluster,
		requestedCurs: requestedCurs,
	}
}

func (h *liveStreamHub) run() {
	defer close(h.runDone)
	for h.ctx.Err() == nil {
		snap := h.snapshotStreams()
		if len(snap.args) == 0 {
			select {
			case <-h.ctx.Done():
				return
			case <-h.wakeCh:
				continue
			}
		}
		streams, err := h.redis.XRead(h.ctx, &redis.XReadArgs{
			Streams: snap.args,
			Count:   liveStreamReadBatchSize,
			Block:   h.blockTimeout,
		}).Result()
		if errors.Is(err, redis.Nil) {
			continue
		}
		if err != nil {
			if h.ctx.Err() != nil {
				return
			}
			select {
			case <-h.ctx.Done():
				return
			case <-time.After(h.errorBackoff):
			}
			continue
		}
		for _, stream := range streams {
			clusterID, ok := snap.keyToCluster[stream.Stream]
			if !ok || len(stream.Messages) == 0 {
				continue
			}
			reqCursor := snap.requestedCurs[clusterID]
			gapOldestID := ""
			if reqCursor != "0-0" {
				qCtx, qCancel := context.WithTimeout(h.ctx, h.queryTimeout)
				oldest, rangeErr := h.redis.XRangeN(qCtx, stream.Stream, "-", "+", 1).Result()
				qCancel()
				if rangeErr == nil && len(oldest) > 0 && cursorBefore(reqCursor, oldest[0].ID) {
					gapOldestID = oldest[0].ID
				}
			}
			var lastID string
			events := make([]LiveRequestLog, 0, len(stream.Messages))
			for _, message := range stream.Messages {
				lastID = message.ID
				if event, decoded := decodeLiveMessage(message); decoded {
					events = append(events, event)
				}
			}
			h.dispatch(clusterID, lastID, gapOldestID, events)
		}
	}
}

func (h *liveStreamHub) dispatch(clusterID, lastID, gapOldestID string, events []LiveRequestLog) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	state, ok := h.clusters[clusterID]
	if !ok {
		return
	}
	if lastID != "" && (state.cursor == "0-0" || cursorBefore(state.cursor, lastID)) {
		state.cursor = lastID
	}
	if gapOldestID != "" {
		for _, sub := range state.subscribers {
			if sub.minCursor == "" || (sub.minCursor != "0-0" && cursorBefore(sub.minCursor, gapOldestID)) {
				sub.trySend(LiveRequestLog{Gap: true})
			}
		}
	}
	for _, event := range events {
		for _, sub := range state.subscribers {
			if sub.minCursor != "" && !cursorBefore(sub.minCursor, event.Cursor) {
				continue
			}
			if !sub.filter.matches(event) {
				continue
			}
			sub.trySend(event)
		}
	}
}

func decodeLiveMessage(message redis.XMessage) (LiveRequestLog, bool) {
	raw, _ := message.Values["event"].(string)
	var event LiveRequestLog
	if json.Unmarshal([]byte(raw), &event) != nil {
		return LiveRequestLog{}, false
	}
	event.Cursor = message.ID
	return event, true
}

func cursorBefore(left, right string) bool {
	l, r := strings.SplitN(left, "-", 2), strings.SplitN(right, "-", 2)
	if len(l) != 2 || len(r) != 2 {
		return false
	}
	lTime, _ := strconv.ParseUint(l[0], 10, 64)
	rTime, _ := strconv.ParseUint(r[0], 10, 64)
	lSequence, _ := strconv.ParseUint(l[1], 10, 64)
	rSequence, _ := strconv.ParseUint(r[1], 10, 64)
	return lTime < rTime || (lTime == rTime && lSequence < rSequence)
}
