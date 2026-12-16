package storage

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestExternalAnalyticsRejectsMetadata(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "[fd00:ec2::254]", "100.100.100.200"} {
		pool, err := OpenExternalAnalytics(t.Context(), "postgresql://test:test@"+host+"/test?sslmode=disable", 1)
		if pool != nil {
			pool.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "blocked by policy") {
			t.Fatalf("%s: %v", host, err)
		}
	}
}

func TestExternalAnalyticsReachesLocalServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	connected := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			conn.Close()
		}
		connected <- err
	}()
	// A TCP stub closes before PostgreSQL startup. Verify that pgx reached it.
	pool, err := OpenExternalAnalytics(ctx, "postgresql://test:test@"+listener.Addr().String()+"/test?sslmode=disable", 1)
	if pool != nil {
		pool.Close()
	}
	select {
	case acceptErr := <-connected:
		if acceptErr != nil {
			t.Fatal(acceptErr)
		}
	case <-ctx.Done():
		t.Fatalf("local database was not contacted: %v", err)
	}
}
