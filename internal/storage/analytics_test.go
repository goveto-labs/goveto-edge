package storage

import (
	"strings"
	"testing"
)

func TestExternalAnalyticsRejectsLocalDial(t *testing.T) {
	for _, host := range []string{"localhost", "[::1]", "10.0.0.1"} {
		pool, err := OpenExternalAnalytics(t.Context(), "postgresql://test:test@"+host+"/test?sslmode=disable", 1)
		if pool != nil {
			pool.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "non-public") {
			t.Fatalf("%s: %v", host, err)
		}
	}
}
