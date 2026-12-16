package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

func TestLiveLogsAcrossReplicasAndReconnectIntegration(t *testing.T) {
	address := os.Getenv("GOVETO_TEST_REDIS_URL")
	if address == "" {
		t.Skip("GOVETO_TEST_REDIS_URL is not set")
	}
	options, err := redis.ParseURL(address)
	if err != nil {
		t.Fatal(err)
	}
	a, b := redis.NewClient(options), redis.NewClient(options)
	t.Cleanup(func() { a.Close(); b.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cluster := uuid.NewString()
	t.Cleanup(func() { a.Del(context.Background(), liveStreamKey(cluster)) })
	producer, subscriber := NewStore(nil, time.Second, a), NewStore(nil, time.Second, b)
	t.Cleanup(func() { producer.Close(); subscriber.Close() })
	stream, err := subscriber.SubscribeFrom(ctx, LiveFilter{ClusterID: cluster, SiteID: "site"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	producer.publish([]WebRequestLog{{ClusterID: cluster, SiteID: "other", Path: "/hidden"}, {ClusterID: cluster, SiteID: "site", Path: "/first"}})
	next := func(events <-chan LiveRequestLog) LiveRequestLog {
		t.Helper()
		select {
		case event := <-events:
			return event
		case <-ctx.Done():
			t.Fatal("live event timed out")
			return LiveRequestLog{}
		}
	}
	first := next(stream)
	if first.Path != "/first" || first.Cursor == "" {
		t.Fatalf("first=%+v", first)
	}
	producer.publish([]WebRequestLog{{ClusterID: cluster, SiteID: "site", Path: "/second"}})
	reconnected, err := producer.SubscribeFrom(ctx, LiveFilter{ClusterID: cluster, SiteID: "site"}, 1, first.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	if second := next(reconnected); second.Path != "/second" || second.Cursor == first.Cursor {
		t.Fatalf("replay=%+v", second)
	}
	if err := a.XTrimMaxLen(ctx, liveStreamKey(cluster), 1).Err(); err != nil {
		t.Fatal(err)
	}
	trimmed, err := subscriber.SubscribeFrom(ctx, LiveFilter{ClusterID: cluster, SiteID: "site"}, 1, first.Cursor)
	if err != nil {
		t.Fatal(err)
	}
	if event := next(trimmed); !event.Gap {
		t.Fatalf("missing gap notice: %+v", event)
	}
	if event := next(trimmed); event.Path != "/second" {
		t.Fatalf("retained replay: %+v", event)
	}
}

func TestSubscribeFromRejectsInvalidCursor(t *testing.T) {
	store := NewStore(nil, time.Second)
	events, err := store.SubscribeFrom(context.Background(), LiveFilter{ClusterID: "cluster-1"}, 1, "not-a-cursor")
	if !errors.Is(err, ErrInvalidLiveCursor) {
		t.Fatalf("err=%v, want ErrInvalidLiveCursor", err)
	}
	if events != nil {
		t.Fatal("expected nil channel for invalid cursor")
	}
}

func TestSubscribeFromInProcessFallback(t *testing.T) {
	store := NewStore(nil, time.Second) // no Redis client: liveRedis == nil
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: "cluster-1"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	store.publish([]WebRequestLog{
		{ClusterID: "cluster-2", Path: "/hidden"},
		{ClusterID: "cluster-1", Path: "/fallback"},
	})
	select {
	case event := <-events:
		if event.Path != "/fallback" {
			t.Fatalf("event=%+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("in-process live event timed out")
	}
}

func TestSubscribeFallsBackWhenRedisFails(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6399"}) // nothing listening
	t.Cleanup(func() { client.Close() })
	store := NewStore(nil, 100*time.Millisecond, client)
	t.Cleanup(store.Close)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := store.Subscribe(ctx, LiveFilter{ClusterID: "cluster-1"}, 1)
	if events == nil {
		t.Fatal("expected fallback in-process channel")
	}
	store.live.Publish([]WebRequestLog{{ClusterID: "cluster-1", Path: "/local"}})
	select {
	case event := <-events:
		if event.Path != "/local" {
			t.Fatalf("event=%+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("fallback live event timed out")
	}
}

func TestPublishAsyncLifecycle(t *testing.T) {
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:6399"}) // nothing listening
	t.Cleanup(func() { client.Close() })
	store := NewStore(nil, time.Second, client)
	store.publish([]WebRequestLog{{ClusterID: "cluster-1"}}) // queued; worker fails against unreachable Redis
	store.Close()
	store.Close() // idempotent
	store.publish([]WebRequestLog{{ClusterID: "cluster-1"}})
	if got := store.publishDropped.Load(); got == 0 {
		t.Fatal("expected dropped events after Close")
	}
}

func TestCursorBeforeDefendsMalformedIDs(t *testing.T) {
	if cursorBefore("garbage", "1-0") || cursorBefore("1-0", "garbage") || cursorBefore("", "") {
		t.Fatal("malformed IDs must not report a gap")
	}
	if !cursorBefore("1-0", "1-1") || !cursorBefore("1-5", "2-0") {
		t.Fatal("valid ordering rejected")
	}
	if cursorBefore("2-0", "1-5") || cursorBefore("1-1", "1-1") {
		t.Fatal("invalid ordering accepted")
	}
}

type fakeLiveStreamClient struct {
	mu      sync.Mutex
	streams map[string][]redis.XMessage
	nextSeq uint64
	notify  chan struct{}

	activeXReads        atomic.Int64
	maxConcurrentXReads atomic.Int64
	totalXReads         atomic.Int64
	xrangeCalls         atomic.Int64
	failNext            atomic.Bool
}

func newFakeLiveStreamClient() *fakeLiveStreamClient {
	return &fakeLiveStreamClient{
		streams: map[string][]redis.XMessage{},
		notify:  make(chan struct{}),
	}
}

func (f *fakeLiveStreamClient) Pipeline() redis.Pipeliner { return nil }

func (f *fakeLiveStreamClient) add(clusterID string, event WebRequestLog) string {
	event.ClusterID = clusterID
	encoded, err := json.Marshal(liveRequestLog(event))
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	f.nextSeq++
	id := fmt.Sprintf("1000-%d", f.nextSeq)
	key := liveStreamKey(clusterID)
	f.streams[key] = append(f.streams[key], redis.XMessage{
		ID:     id,
		Values: map[string]any{"event": string(encoded)},
	})
	close(f.notify)
	f.notify = make(chan struct{})
	f.mu.Unlock()
	return id
}

func (f *fakeLiveStreamClient) trim(clusterID string, keepLast int) {
	f.mu.Lock()
	key := liveStreamKey(clusterID)
	entries := f.streams[key]
	if keepLast < len(entries) {
		f.streams[key] = append([]redis.XMessage(nil), entries[len(entries)-keepLast:]...)
	}
	f.mu.Unlock()
}

func (f *fakeLiveStreamClient) XRevRangeN(ctx context.Context, stream, start, stop string, count int64) *redis.XMessageSliceCmd {
	if ctx.Err() != nil {
		return redis.NewXMessageSliceCmdResult(nil, ctx.Err())
	}
	if f.failNext.Swap(false) {
		return redis.NewXMessageSliceCmdResult(nil, errors.New("simulated redis failure"))
	}
	f.mu.Lock()
	entries := f.streams[stream]
	var out []redis.XMessage
	for i := len(entries) - 1; i >= 0 && int64(len(out)) < count; i-- {
		out = append(out, entries[i])
	}
	f.mu.Unlock()
	return redis.NewXMessageSliceCmdResult(out, nil)
}

func (f *fakeLiveStreamClient) XRangeN(ctx context.Context, stream, start, stop string, count int64) *redis.XMessageSliceCmd {
	if ctx.Err() != nil {
		return redis.NewXMessageSliceCmdResult(nil, ctx.Err())
	}
	f.xrangeCalls.Add(1)
	exclusive := strings.HasPrefix(start, "(")
	startID := strings.TrimPrefix(start, "(")

	f.mu.Lock()
	entries := f.streams[stream]
	var out []redis.XMessage
	for _, msg := range entries {
		if start != "-" {
			if exclusive {
				if !cursorBefore(startID, msg.ID) {
					continue
				}
			} else if cursorBefore(msg.ID, startID) {
				continue
			}
		}
		if stop != "+" && cursorBefore(stop, msg.ID) {
			break
		}
		out = append(out, msg)
		if count > 0 && int64(len(out)) >= count {
			break
		}
	}
	f.mu.Unlock()
	return redis.NewXMessageSliceCmdResult(out, nil)
}

func (f *fakeLiveStreamClient) collect(keys, cursors []string, count int) ([]redis.XStream, <-chan struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var result []redis.XStream
	for i, key := range keys {
		cursor := cursors[i]
		var matched []redis.XMessage
		for _, msg := range f.streams[key] {
			if cursor == "0-0" || cursorBefore(cursor, msg.ID) {
				matched = append(matched, msg)
				if count > 0 && len(matched) >= count {
					break
				}
			}
		}
		if len(matched) > 0 {
			result = append(result, redis.XStream{Stream: key, Messages: matched})
		}
	}
	return result, f.notify
}

func (f *fakeLiveStreamClient) XRead(ctx context.Context, a *redis.XReadArgs) *redis.XStreamSliceCmd {
	cur := f.activeXReads.Add(1)
	defer f.activeXReads.Add(-1)
	for {
		prev := f.maxConcurrentXReads.Load()
		if cur <= prev || f.maxConcurrentXReads.CompareAndSwap(prev, cur) {
			break
		}
	}
	f.totalXReads.Add(1)

	half := len(a.Streams) / 2
	keys := a.Streams[:half]
	cursors := a.Streams[half:]

	if res, _ := f.collect(keys, cursors, int(a.Count)); len(res) > 0 {
		return redis.NewXStreamSliceCmdResult(res, nil)
	}
	if a.Block <= 0 {
		return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
	}
	timer := time.NewTimer(a.Block)
	defer timer.Stop()
	for {
		res, waitCh := f.collect(keys, cursors, int(a.Count))
		if len(res) > 0 {
			return redis.NewXStreamSliceCmdResult(res, nil)
		}
		select {
		case <-ctx.Done():
			return redis.NewXStreamSliceCmdResult(nil, ctx.Err())
		case <-timer.C:
			return redis.NewXStreamSliceCmdResult(nil, redis.Nil)
		case <-waitCh:
		}
	}
}

func newTestSharedStore(t *testing.T, fake *fakeLiveStreamClient) *Store {
	t.Helper()
	store := NewStore(nil, time.Second)
	store.attachLiveRedis(fake)
	store.liveHub.blockTimeout = 20 * time.Millisecond
	store.liveHub.errorBackoff = 10 * time.Millisecond
	t.Cleanup(store.Close)
	return store
}

func TestLiveStreamHubMultiplexesManySubscribersOntoSingleXRead(t *testing.T) {
	fake := newFakeLiveStreamClient()
	store := newTestSharedStore(t, fake)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const numSubscribers = 20
	channels := make([]<-chan LiveRequestLog, numSubscribers)
	for i := range numSubscribers {
		cluster := "cluster-a"
		site := "site-1"
		if i%2 == 1 {
			cluster = "cluster-b"
			site = "site-2"
		}
		ch, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: cluster, SiteID: site}, 16, "")
		if err != nil {
			t.Fatalf("subscriber %d failed: %v", i, err)
		}
		channels[i] = ch
	}

	// Publish matching and non-matching events to both clusters.
	fake.add("cluster-a", WebRequestLog{SiteID: "other", Path: "/ignore-a"})
	fake.add("cluster-a", WebRequestLog{SiteID: "site-1", Path: "/event-a"})
	fake.add("cluster-b", WebRequestLog{SiteID: "site-2", Path: "/event-b"})

	for i, ch := range channels {
		wantPath := "/event-a"
		if i%2 == 1 {
			wantPath = "/event-b"
		}
		select {
		case event := <-ch:
			if event.Path != wantPath || event.Cursor == "" {
				t.Fatalf("subscriber %d got %+v, want path %s", i, event, wantPath)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("subscriber %d timed out waiting for %s", i, wantPath)
		}
	}

	if maxCon := fake.maxConcurrentXReads.Load(); maxCon != 1 {
		t.Fatalf("maxConcurrentXReads=%d, want 1 (20 subscribers must share a single XREAD loop)", maxCon)
	}
}

func TestLiveStreamHubReplayGapAndSeamlessLiveHandoff(t *testing.T) {
	fake := newFakeLiveStreamClient()
	store := newTestSharedStore(t, fake)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	id1 := fake.add("cluster-1", WebRequestLog{SiteID: "s1", Path: "/one"})
	id2 := fake.add("cluster-1", WebRequestLog{SiteID: "s1", Path: "/two"})
	fake.add("cluster-1", WebRequestLog{SiteID: "other", Path: "/skip"})
	id3 := fake.add("cluster-1", WebRequestLog{SiteID: "s1", Path: "/three"})

	// Reconnect from id1: must replay /two and /three, then receive live /four without duplicates.
	ch, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: "cluster-1", SiteID: "s1"}, 8, id1)
	if err != nil {
		t.Fatalf("SubscribeFrom replay failed: %v", err)
	}

	readEvent := func(events <-chan LiveRequestLog) LiveRequestLog {
		t.Helper()
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("channel closed unexpectedly")
			}
			return ev
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for event")
			return LiveRequestLog{}
		}
	}

	if ev := readEvent(ch); ev.Path != "/two" || ev.Cursor != id2 {
		t.Fatalf("first replay=%+v, want /two (%s)", ev, id2)
	}
	if ev := readEvent(ch); ev.Path != "/three" || ev.Cursor != id3 {
		t.Fatalf("second replay=%+v, want /three (%s)", ev, id3)
	}

	id4 := fake.add("cluster-1", WebRequestLog{SiteID: "s1", Path: "/four"})
	if ev := readEvent(ch); ev.Path != "/four" || ev.Cursor != id4 {
		t.Fatalf("live handoff=%+v, want /four (%s)", ev, id4)
	}

	// Trim stream so id1 is evicted, then reconnect from id1: must emit Gap then retained /four.
	fake.trim("cluster-1", 1)
	gapCh, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: "cluster-1", SiteID: "s1"}, 8, id1)
	if err != nil {
		t.Fatalf("SubscribeFrom trimmed failed: %v", err)
	}
	if ev := readEvent(gapCh); !ev.Gap {
		t.Fatalf("expected gap event, got %+v", ev)
	}
	if ev := readEvent(gapCh); ev.Path != "/four" || ev.Cursor != id4 {
		t.Fatalf("post-gap replay=%+v, want /four (%s)", ev, id4)
	}
	id5 := fake.add("cluster-1", WebRequestLog{SiteID: "s1", Path: "/five"})
	if ev := readEvent(gapCh); ev.Path != "/five" || ev.Cursor != id5 {
		t.Fatalf("post-gap live=%+v, want /five (%s)", ev, id5)
	}

	if maxCon := fake.maxConcurrentXReads.Load(); maxCon > 1 {
		t.Fatalf("maxConcurrentXReads=%d, want <= 1", maxCon)
	}
	if fake.xrangeCalls.Load() == 0 {
		t.Fatal("expected non-blocking XRangeN calls for cursor replay")
	}
}

func TestLiveStreamHubSlowSubscriberGetsGapWithoutBlockingPeers(t *testing.T) {
	fake := newFakeLiveStreamClient()
	store := newTestSharedStore(t, fake)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	slow, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: "c1"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	fast, err := store.SubscribeFrom(ctx, LiveFilter{ClusterID: "c1"}, 16, "")
	if err != nil {
		t.Fatal(err)
	}

	// Publish 3 events without draining slow; fast must receive all 3 promptly.
	fake.add("c1", WebRequestLog{Path: "/1"})
	fake.add("c1", WebRequestLog{Path: "/2"})
	fake.add("c1", WebRequestLog{Path: "/3"})

	for _, want := range []string{"/1", "/2", "/3"} {
		select {
		case ev := <-fast:
			if ev.Path != want {
				t.Fatalf("fast got %s, want %s", ev.Path, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("fast subscriber stalled waiting for %s", want)
		}
	}

	// Drain slow's single buffered event, then publish another so slow sees a Gap notice.
	select {
	case ev := <-slow:
		if ev.Path != "/1" {
			t.Fatalf("slow first=%+v, want /1", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow missing first event")
	}
	fake.add("c1", WebRequestLog{Path: "/4"})
	select {
	case ev := <-slow:
		if !ev.Gap {
			t.Fatalf("slow expected gap after overflow, got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slow timed out waiting for gap")
	}
}

func TestLiveStreamHubCleanupOnCancelAndClose(t *testing.T) {
	fake := newFakeLiveStreamClient()
	store := newTestSharedStore(t, fake)

	ctx1, cancel1 := context.WithCancel(context.Background())
	ch1, err := store.SubscribeFrom(ctx1, LiveFilter{ClusterID: "c1"}, 4, "")
	if err != nil {
		t.Fatal(err)
	}
	cancel1()

	// Channel must close promptly once context cancels.
	select {
	case _, ok := <-ch1:
		if ok {
			t.Fatal("expected ch1 to be closed after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ch1 did not close after cancel")
	}

	// Hub should drop the cluster and stop polling Redis once no subscribers remain.
	deadline := time.Now().Add(2 * time.Second)
	for {
		store.liveHub.mu.Lock()
		remaining := len(store.liveHub.clusters)
		store.liveHub.mu.Unlock()
		if remaining == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 0 tracked clusters after unsubscribe, got %d", remaining)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Verify Store.Close closes active subscribers and stops the reader cleanly.
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	ch2, err := store.SubscribeFrom(ctx2, LiveFilter{ClusterID: "c2"}, 4, "")
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	select {
	case _, ok := <-ch2:
		if ok {
			t.Fatal("expected ch2 to be closed after Store.Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ch2 did not close after Store.Close")
	}
	if _, err := store.SubscribeFrom(context.Background(), LiveFilter{ClusterID: "c2"}, 4, ""); err == nil {
		t.Fatal("expected error subscribing to closed store")
	}
}
