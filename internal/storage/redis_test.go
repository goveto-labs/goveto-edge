package storage

import (
	"runtime"
	"testing"
	"time"
)

func TestParseRedisOptionsAppliesDefaults(t *testing.T) {
	opts, err := parseRedisOptions("redis://127.0.0.1:6379/0", RedisOptions{})
	if err != nil {
		t.Fatalf("parseRedisOptions failed: %v", err)
	}
	wantPool := max(defaultRedisPoolSize, 10*runtime.GOMAXPROCS(0))
	if opts.PoolSize != wantPool {
		t.Fatalf("PoolSize=%d, want %d", opts.PoolSize, wantPool)
	}
	if opts.PoolTimeout != defaultRedisPoolTimeout {
		t.Fatalf("PoolTimeout=%v, want %v", opts.PoolTimeout, defaultRedisPoolTimeout)
	}
}

func TestParseRedisOptionsRespectsURLAndOverrides(t *testing.T) {
	opts, err := parseRedisOptions("redis://127.0.0.1:6379/0?pool_size=32&pool_timeout=5s", RedisOptions{})
	if err != nil {
		t.Fatalf("parseRedisOptions failed: %v", err)
	}
	if opts.PoolSize != 32 {
		t.Fatalf("PoolSize=%d, want 32", opts.PoolSize)
	}
	if opts.PoolTimeout != 5*time.Second {
		t.Fatalf("PoolTimeout=%v, want 5s", opts.PoolTimeout)
	}

	isolated, err := parseRedisOptions("redis://127.0.0.1:6379/0?pool_size=32", RedisOptions{
		PoolSize:     8,
		MinIdleConns: 2,
		PoolTimeout:  time.Second,
	})
	if err != nil {
		t.Fatalf("parseRedisOptions isolated failed: %v", err)
	}
	if isolated.PoolSize != 8 || isolated.MinIdleConns != 2 || isolated.PoolTimeout != time.Second {
		t.Fatalf("unexpected isolated options: PoolSize=%d MinIdleConns=%d PoolTimeout=%v",
			isolated.PoolSize, isolated.MinIdleConns, isolated.PoolTimeout)
	}
}

func TestParseRedisOptionsRejectsInvalidURL(t *testing.T) {
	if _, err := parseRedisOptions("://bad-url", RedisOptions{}); err == nil {
		t.Fatal("expected error for invalid Redis URL")
	}
}
