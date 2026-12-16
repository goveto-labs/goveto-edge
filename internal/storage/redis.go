package storage

import (
	"context"
	"fmt"
	"runtime"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	defaultRedisPoolSize    = 64
	defaultRedisPoolTimeout = 2 * time.Second
)

// RedisOptions customizes pool sizing for isolated Redis clients (such as
// analytics live log streaming) so blocking stream readers cannot starve
// latency-sensitive callers sharing the primary pool.
type RedisOptions struct {
	PoolSize     int
	MinIdleConns int
	PoolTimeout  time.Duration
}

func parseRedisOptions(redisURL string, overrides RedisOptions) (*redis.Options, error) {
	options, err := redis.ParseURL(redisURL)
	if err != nil {
		return nil, fmt.Errorf("parse redis URL: %w", err)
	}
	if options.PoolSize == 0 {
		options.PoolSize = max(defaultRedisPoolSize, 10*runtime.GOMAXPROCS(0))
	}
	if options.PoolTimeout == 0 {
		options.PoolTimeout = defaultRedisPoolTimeout
	}
	if overrides.PoolSize > 0 {
		options.PoolSize = overrides.PoolSize
	}
	if overrides.MinIdleConns > 0 {
		options.MinIdleConns = overrides.MinIdleConns
	}
	if overrides.PoolTimeout > 0 {
		options.PoolTimeout = overrides.PoolTimeout
	}
	return options, nil
}

func OpenRedis(ctx context.Context, redisURL string) (*redis.Client, error) {
	return OpenRedisWithOptions(ctx, redisURL, RedisOptions{})
}

func OpenRedisWithOptions(ctx context.Context, redisURL string, overrides RedisOptions) (*redis.Client, error) {
	options, err := parseRedisOptions(redisURL, overrides)
	if err != nil {
		return nil, err
	}
	client := redis.NewClient(options)
	if err := client.Ping(ctx).Err(); err != nil {
		client.Close()
		return nil, fmt.Errorf("ping redis: %w", err)
	}
	return client, nil
}
