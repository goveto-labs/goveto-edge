// Package releasecheck checks GitHub Releases for newer control-plane images.
package releasecheck

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"goveto-edge/internal/buildinfo"
	"goveto-edge/internal/outboundhttp"
)

const (
	DefaultReleaseAPIURL   = "https://api.github.com/repos/goveto-labs/goveto-edge/releases/latest"
	DefaultImageRepository = "ghcr.io/goveto-labs/goveto-edge"
	DefaultReleasePageURL  = "https://github.com/goveto-labs/goveto-edge/releases"

	defaultSuccessCacheTTL = 1 * time.Hour
	defaultErrorCacheTTL   = 5 * time.Minute
	maxResponseBytes       = 1 << 20
	requestTimeout         = 10 * time.Second
)

type Status struct {
	CurrentVersion  string     `json:"current_version"`
	LatestVersion   string     `json:"latest_version,omitempty"`
	UpdateAvailable bool       `json:"update_available"`
	Image           string     `json:"image,omitempty"`
	ReleaseURL      string     `json:"release_url,omitempty"`
	ReleaseName     string     `json:"release_name,omitempty"`
	PublishedAt     *time.Time `json:"published_at,omitempty"`
	CheckedAt       time.Time  `json:"checked_at"`
	Error           string     `json:"error,omitempty"`
}

type githubRelease struct {
	TagName     string     `json:"tag_name"`
	Name        string     `json:"name"`
	HTMLURL     string     `json:"html_url"`
	Draft       bool       `json:"draft"`
	Prerelease  bool       `json:"prerelease"`
	PublishedAt *time.Time `json:"published_at"`
}

type Options struct {
	APIURL          string
	ImageRepository string
	CurrentVersion  func() string
	HTTPClient      *http.Client
	Now             func() time.Time
	SuccessCacheTTL time.Duration
	ErrorCacheTTL   time.Duration
	Disabled        bool
}

type Checker struct {
	apiURL          string
	imageRepository string
	currentVersion  func() string
	httpClient      *http.Client
	now             func() time.Time
	successCacheTTL time.Duration
	errorCacheTTL   time.Duration
	disabled        bool

	mu        sync.Mutex
	cached    *Status
	expiresAt time.Time
	inflight  *inflightCall
}

type inflightCall struct {
	done   chan struct{}
	result Status
}

func NewChecker(opts ...Options) *Checker {
	var cfg Options
	if len(opts) > 0 {
		cfg = opts[0]
	}
	if strings.TrimSpace(cfg.APIURL) == "" {
		cfg.APIURL = DefaultReleaseAPIURL
	}
	if strings.TrimSpace(cfg.ImageRepository) == "" {
		cfg.ImageRepository = DefaultImageRepository
	}
	if cfg.CurrentVersion == nil {
		cfg.CurrentVersion = buildinfo.Current
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = outboundhttp.NewPolicy().Client("https")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SuccessCacheTTL <= 0 {
		cfg.SuccessCacheTTL = defaultSuccessCacheTTL
	}
	if cfg.ErrorCacheTTL <= 0 {
		cfg.ErrorCacheTTL = defaultErrorCacheTTL
	}
	if !cfg.Disabled {
		if disabled, err := strconv.ParseBool(strings.TrimSpace(os.Getenv("GOVETO_UPDATE_CHECK_DISABLED"))); err == nil && disabled {
			cfg.Disabled = true
		}
	}
	return &Checker{
		apiURL:          cfg.APIURL,
		imageRepository: strings.TrimSuffix(cfg.ImageRepository, "/"),
		currentVersion:  cfg.CurrentVersion,
		httpClient:      cfg.HTTPClient,
		now:             cfg.Now,
		successCacheTTL: cfg.SuccessCacheTTL,
		errorCacheTTL:   cfg.ErrorCacheTTL,
		disabled:        cfg.Disabled,
	}
}

func (c *Checker) Check(ctx context.Context, forceRefresh bool) Status {
	current := c.currentVersion()
	if c.disabled {
		return Status{
			CurrentVersion: current,
			CheckedAt:      c.now().UTC(),
		}
	}

	c.mu.Lock()
	now := c.now()
	if !forceRefresh && c.cached != nil && now.Before(c.expiresAt) {
		result := *c.cached
		c.mu.Unlock()
		return result
	}
	if c.inflight != nil {
		call := c.inflight
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.result
		case <-ctx.Done():
			return Status{
				CurrentVersion: current,
				CheckedAt:      c.now().UTC(),
				Error:          ctx.Err().Error(),
			}
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	c.inflight = call
	c.mu.Unlock()

	result := c.fetch(ctx, current)

	c.mu.Lock()
	c.cached = &result
	ttl := c.successCacheTTL
	if result.Error != "" {
		ttl = c.errorCacheTTL
	}
	c.expiresAt = c.now().Add(ttl)
	c.inflight = nil
	call.result = result
	close(call.done)
	c.mu.Unlock()

	return result
}

func (c *Checker) fetch(ctx context.Context, current string) Status {
	checkedAt := c.now().UTC()
	status := Status{
		CurrentVersion: current,
		CheckedAt:      checkedAt,
	}

	reqCtx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.apiURL, nil)
	if err != nil {
		status.Error = fmt.Sprintf("build update check request: %v", err)
		return status
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "goveto-edge/"+current)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		status.Error = "unable to reach GitHub Releases"
		return status
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		status.Error = fmt.Sprintf("GitHub Releases returned HTTP %d", resp.StatusCode)
		return status
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		status.Error = "failed to read GitHub Releases response"
		return status
	}

	var release githubRelease
	if err := json.Unmarshal(body, &release); err != nil {
		status.Error = "invalid GitHub Releases response"
		return status
	}

	if release.Draft || release.Prerelease {
		return status
	}

	latest := normalizeVersion(release.TagName)
	if !semver.IsValid(latest) {
		status.Error = "latest GitHub release tag is not a valid semantic version"
		return status
	}

	imageTag := strings.ReplaceAll(latest, "+", "_")
	status.LatestVersion = latest
	status.Image = c.imageRepository + ":" + imageTag
	status.ReleaseURL = strings.TrimSpace(release.HTMLURL)
	if status.ReleaseURL == "" {
		status.ReleaseURL = DefaultReleasePageURL + "/tag/" + latest
	}
	status.ReleaseName = strings.TrimSpace(release.Name)
	status.PublishedAt = release.PublishedAt
	status.UpdateAvailable = semver.IsValid(current) && semver.Compare(current, latest) < 0
	return status
}

func normalizeVersion(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if !strings.HasPrefix(value, "v") {
		value = "v" + value
	}
	return value
}
