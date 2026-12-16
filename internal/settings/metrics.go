package settings

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

const MetricsKey = "prometheus.metrics"

var ErrInvalidMetricsToken = errors.New("provide a dedicated Prometheus bearer token without spaces or control characters")

type MetricsConfig struct {
	Enabled   bool   `json:"enabled"`
	TokenHash string `json:"token_hash,omitempty"`
}

func (s *Store) Metrics(ctx context.Context) (MetricsConfig, error) {
	var cfg MetricsConfig
	_, err := s.Get(ctx, MetricsKey, &cfg)
	return cfg, err
}

func validMetricsToken(token string) bool {
	// The API key middleware reserves the gve1_ prefix for cluster keys.
	if token == "" || strings.HasPrefix(token, "gve1_") {
		return false
	}
	for _, r := range token {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}

func metricsTokenHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

func (cfg MetricsConfig) Accepts(token string) bool {
	return cfg.Enabled && token != "" && subtle.ConstantTimeCompare([]byte(cfg.TokenHash), []byte(metricsTokenHash(token))) == 1
}

// Admin updates serialize on the common settings rows before this read.
// A blank token therefore preserves even a concurrently rotated digest.
func (s *Store) applyMetrics(ctx context.Context, update *PreparedAdminSettingsUpdate) error {
	cfg, err := s.Metrics(ctx)
	if err != nil {
		return err
	}
	previous := cfg
	if update.metricsEnabled != nil {
		cfg.Enabled = *update.metricsEnabled
	}
	if update.metricsTokenHash != "" {
		cfg.TokenHash = update.metricsTokenHash
	}
	if cfg.Enabled && cfg.TokenHash == "" {
		return ErrInvalidMetricsToken
	}
	if cfg == previous {
		return nil
	}
	return s.Set(ctx, MetricsKey, cfg, "Prometheus scrape endpoint and bearer token digest")
}
