package releasecheck

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func newTestHTTPClient(handler http.HandlerFunc) *http.Client {
	return &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			handler(rec, req)
			return rec.Result(), nil
		}),
	}
}

func TestCheckerDetectsNewerReleaseAndCachesResult(t *testing.T) {
	var hits atomic.Int32
	publishedAt := time.Date(2026, time.December, 16, 12, 0, 0, 0, time.UTC)

	client := newTestHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName:     "v0.2.0",
			Name:        "v0.2.0",
			HTMLURL:     "https://github.com/goveto-labs/goveto-edge/releases/tag/v0.2.0",
			PublishedAt: &publishedAt,
		})
	})

	now := time.Date(2026, time.December, 16, 18, 0, 0, 0, time.UTC)
	checker := NewChecker(Options{
		APIURL:         "https://api.github.test/repos/goveto-labs/goveto-edge/releases/latest",
		CurrentVersion: func() string { return "v0.1.0" },
		HTTPClient:     client,
		Now:            func() time.Time { return now },
	})

	first := checker.Check(context.Background(), false)
	if !first.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=true, got %#v", first)
	}
	if first.LatestVersion != "v0.2.0" {
		t.Fatalf("latest=%q, want v0.2.0", first.LatestVersion)
	}
	if first.Image != "ghcr.io/goveto-labs/goveto-edge:v0.2.0" {
		t.Fatalf("image=%q", first.Image)
	}
	if first.ReleaseURL != "https://github.com/goveto-labs/goveto-edge/releases/tag/v0.2.0" {
		t.Fatalf("releaseURL=%q", first.ReleaseURL)
	}

	second := checker.Check(context.Background(), false)
	if hits.Load() != 1 || second.LatestVersion != "v0.2.0" {
		t.Fatalf("expected cached response (hits=%d): %#v", hits.Load(), second)
	}

	_ = checker.Check(context.Background(), true)
	if hits.Load() != 2 {
		t.Fatalf("expected force refresh to re-query (hits=%d)", hits.Load())
	}
}

func TestCheckerSkipsUpgradeForCurrentOrDevBuild(t *testing.T) {
	client := newTestHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(githubRelease{
			TagName: "v0.2.0",
			HTMLURL: "https://github.com/goveto-labs/goveto-edge/releases/tag/v0.2.0",
		})
	})

	for _, current := range []string{"v0.2.0", "v0.3.0", "dev"} {
		checker := NewChecker(Options{
			APIURL:         "https://api.github.test/repos/goveto-labs/goveto-edge/releases/latest",
			CurrentVersion: func() string { return current },
			HTTPClient:     client,
		})
		status := checker.Check(context.Background(), false)
		if status.UpdateAvailable {
			t.Fatalf("current=%q unexpectedly reported UpdateAvailable: %#v", current, status)
		}
		if status.LatestVersion != "v0.2.0" {
			t.Fatalf("current=%q expected latest=v0.2.0, got %#v", current, status)
		}
	}
}

func TestCheckerHandlesUpstreamErrorsGracefully(t *testing.T) {
	client := newTestHTTPClient(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	checker := NewChecker(Options{
		APIURL:         "https://api.github.test/repos/goveto-labs/goveto-edge/releases/latest",
		CurrentVersion: func() string { return "v0.1.0" },
		HTTPClient:     client,
	})

	status := checker.Check(context.Background(), false)
	if status.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false on error: %#v", status)
	}
	if !strings.Contains(status.Error, "403") {
		t.Fatalf("expected HTTP 403 error message, got: %#v", status)
	}
}
