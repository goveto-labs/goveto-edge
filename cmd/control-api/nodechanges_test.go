package main

import (
	"testing"
	"time"
)

func TestNodeChangesCoalesceAndRecheck(t *testing.T) {
	q := nodeChanges{pending: map[string]nodeChange{}}
	for range 10000 {
		q.notify(t.Context(), "a")
	}
	if id, publish, ok := q.take(time.Now()); !ok || !publish || id != "a" {
		t.Fatal("missing initial change")
	}
	q.notify(t.Context(), "a")
	if _, _, ok := q.take(time.Now()); ok {
		t.Fatal("concurrent change")
	}
	q.finish("a", true)
	if _, publish, ok := q.take(time.Now()); !ok || !publish {
		t.Fatal("lost change")
	}
	q.finish("a", true)
	if _, _, ok := q.take(time.Now()); ok {
		t.Fatal("early recheck")
	}
	if _, publish, ok := q.take(time.Now().Add(time.Hour)); !ok || publish {
		t.Fatal("expected DNS only")
	}
	q.finish("a", false)
	if len(q.pending) != 0 {
		t.Fatal("retained stale cluster")
	}
}
