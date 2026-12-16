package analytics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/analytics"
	"goveto-edge/internal/auth"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/storage/gen/client"
)

const (
	defaultMaxLiveStreams             = 64
	defaultMaxLiveStreamsPerPrincipal = 8
)

type liveStreamLimiter struct {
	mu              sync.Mutex
	maxGlobal       int
	maxPerPrincipal int
	activeGlobal    int
	activeByKey     map[string]int
}

func newLiveStreamLimiter(maxGlobal, maxPerPrincipal int) *liveStreamLimiter {
	if maxGlobal <= 0 {
		maxGlobal = defaultMaxLiveStreams
	}
	if maxPerPrincipal <= 0 || maxPerPrincipal > maxGlobal {
		maxPerPrincipal = min(defaultMaxLiveStreamsPerPrincipal, maxGlobal)
	}
	return &liveStreamLimiter{
		maxGlobal:       maxGlobal,
		maxPerPrincipal: maxPerPrincipal,
		activeByKey:     map[string]int{},
	}
}

func (l *liveStreamLimiter) acquire(principal string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.activeGlobal >= l.maxGlobal {
		return nil, false
	}
	if principal != "" && l.activeByKey[principal] >= l.maxPerPrincipal {
		return nil, false
	}
	l.activeGlobal++
	if principal != "" {
		l.activeByKey[principal]++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.activeGlobal--
			if principal != "" {
				if remaining := l.activeByKey[principal] - 1; remaining <= 0 {
					delete(l.activeByKey, principal)
				} else {
					l.activeByKey[principal] = remaining
				}
			}
		})
	}, true
}

func (l *liveStreamLimiter) active() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.activeGlobal
}

func liveStreamPrincipal(c *echo.Context) string {
	if uid := auth.CurrentUID(c); uid != "" {
		return "user:" + uid
	}
	if key := auth.CurrentAPIKey(c); key != nil {
		if key.KeyID != "" {
			return "api_key:" + key.KeyID
		}
		if key.Prefix != "" {
			return "api_key:" + key.Prefix
		}
	}
	if ip := strings.TrimSpace(c.RealIP()); ip != "" {
		return "ip:" + ip
	}
	return "anonymous"
}

func Register(e *echo.Echo, db *client.Client, store *analytics.Store) {
	if store == nil {
		return
	}

	require := []echo.MiddlewareFunc{auth.RequireAuth, clusteraccess.Require(db)}
	streamLimiter := newLiveStreamLimiter(defaultMaxLiveStreams, defaultMaxLiveStreamsPerPrincipal)

	e.GET("/api/v1/clusters/:cluster_id/analytics/summary", summary(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/overview", monitoringOverview(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/top-urls", top(store, "url"), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/top-ips", top(store, "ip"), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/traffic", traffic(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/waf/traffic", wafTraffic(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/rankings/:dimension", ranking(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/distributions/:dimension", ranking(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/nodes/runtime", nodeRuntime(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/nodes/runtime/latest", latestNodeRuntime(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/nodes/logs", nodeLogs(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/sites/logs", siteLogs(store), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/logs/stream", liveLogsWithLimiter(store, streamLimiter), require...)
	e.GET("/api/v1/clusters/:cluster_id/analytics/waf", wafStats(store), require...)
}

func liveLogs(s *analytics.Store) echo.HandlerFunc {
	return liveLogsWithLimiter(s, newLiveStreamLimiter(defaultMaxLiveStreams, defaultMaxLiveStreamsPerPrincipal))
}

func liveLogsWithLimiter(s *analytics.Store, limiter *liveStreamLimiter) echo.HandlerFunc {
	if limiter == nil {
		limiter = newLiveStreamLimiter(defaultMaxLiveStreams, defaultMaxLiveStreamsPerPrincipal)
	}
	return func(c *echo.Context) error {
		release, allowed := limiter.acquire(liveStreamPrincipal(c))
		if !allowed {
			c.Response().Header().Set("Retry-After", "5")
			return echo.NewHTTPError(http.StatusTooManyRequests, "too many concurrent live log streams")
		}
		defer release()

		ctx, cancel := context.WithCancel(c.Request().Context())
		defer cancel()
		filter := analytics.LiveFilter{
			ClusterID: c.Param("cluster_id"), SiteID: c.QueryParam("site_id"),
			NodeID: c.QueryParam("node_id"),
		}
		events, err := s.SubscribeFrom(ctx, filter, 256, c.Request().Header.Get("Last-Event-ID"))
		if errors.Is(err, analytics.ErrInvalidLiveCursor) {
			// EventSource would reconnect forever with the same invalid
			// Last-Event-ID; ignore the cursor and start from the latest event.
			events, err = s.SubscribeFrom(ctx, filter, 256, "")
		}
		if err != nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "live logs unavailable")
		}
		response := c.Response()
		response.Header().Set("Content-Type", "text/event-stream")
		response.Header().Set("Cache-Control", "no-cache, no-transform")
		response.Header().Set("Connection", "keep-alive")
		response.Header().Set("X-Accel-Buffering", "no")
		response.WriteHeader(http.StatusOK)

		_ = http.NewResponseController(response).SetWriteDeadline(time.Time{})

		heartbeat := time.NewTicker(15 * time.Second)
		defer heartbeat.Stop()
		if _, err := fmt.Fprint(response, "event: ready\ndata: {}\n\n"); err != nil {
			return nil
		}
		_ = http.NewResponseController(response).Flush()
		for {
			select {
			case <-ctx.Done():
				return nil
			case event, ok := <-events:
				if !ok {
					return nil
				}
				if event.Gap {
					if _, err := fmt.Fprint(response, "event: gap\ndata: {\"message\":\"Live retention exceeded; query historical logs for the missing interval.\"}\n\n"); err != nil {
						return nil
					}
					_ = http.NewResponseController(response).Flush()
					continue
				}
				encoded, err := json.Marshal(event)
				if err != nil {
					continue
				}
				if event.Cursor != "" {
					if _, err := fmt.Fprintf(response, "id: %s\nevent: access_log\ndata: %s\n\n", event.Cursor, encoded); err != nil {
						return nil
					}
				} else if _, err := fmt.Fprintf(response, "event: access_log\ndata: %s\n\n", encoded); err != nil {
					return nil
				}
				_ = http.NewResponseController(response).Flush()
			case <-heartbeat.C:
				if _, err := fmt.Fprint(response, ": keepalive\n\n"); err != nil {
					return nil
				}
				_ = http.NewResponseController(response).Flush()
			}
		}
	}
}

func wafStats(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		siteID := c.QueryParam("site_id")
		if siteID == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "site_id is required")
		}
		from, to, err := period(c)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid time range")
		}
		limit := 100
		if value, parseErr := strconv.Atoi(c.QueryParam("limit")); parseErr == nil && value > 0 && value <= 500 {
			limit = value
		}
		items, err := s.WAFRuleStats(c.Request().Context(), c.Param("cluster_id"), siteID, from, to, limit)
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, items)
	}
}

func siteLogs(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		siteID := strings.TrimSpace(c.QueryParam("site_id"))
		page := 1
		if raw := c.QueryParam("page"); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 1 || value > analytics.MaxLogPage {
				return echo.NewHTTPError(http.StatusBadRequest, fmt.Sprintf("page must be between 1 and %d", analytics.MaxLogPage))
			}
			page = value
		}
		pageSize := 25
		if value, err := strconv.Atoi(c.QueryParam("page_size")); err == nil && value > 0 && value <= 100 {
			pageSize = value
		}
		search := strings.TrimSpace(c.QueryParam("query"))
		if len(search) > 256 {
			return echo.NewHTTPError(http.StatusBadRequest, "query must be at most 256 characters")
		}
		items, err := s.SiteRequestLogs(
			c.Request().Context(), c.Param("cluster_id"), siteID, search, page, pageSize,
		)
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, items)
	}
}

func nodeLogs(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		nodeID := c.QueryParam("node_id")
		if nodeID == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "node_id is required")
		}
		limit := 100
		if value, err := strconv.Atoi(c.QueryParam("limit")); err == nil && value > 0 && value <= 500 {
			limit = value
		}
		items, err := s.NodeRequestLogs(c.Request().Context(), c.Param("cluster_id"), nodeID, limit)
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, items)
	}
}

// @summary Monitoring traffic overview
// @description Today, yesterday and current-month traffic totals.
// @Tags analytics
func monitoringOverview(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		result, err := s.MonitoringOverview(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
		)
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary Latest node runtime metrics
// @description Latest recorded runtime metric for each node.
// @Tags analytics
func latestNodeRuntime(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := s.LatestNodeRuntime(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("node_id"),
		)
		if err != nil {
			return err
		}

		return types.JSON(c, http.StatusOK, items)
	}
}

type trafficResponse struct {
	Period      string                   `json:"period"`
	Granularity string                   `json:"granularity"`
	Series      []analytics.TrafficPoint `json:"series"`
}
type wafTrafficResponse struct {
	Period      string               `json:"period"`
	Granularity string               `json:"granularity"`
	Series      []analytics.WAFPoint `json:"series"`
}
type nodeRuntimeResponse struct {
	Period string                       `json:"period"`
	Series []analytics.NodeRuntimePoint `json:"series"`
}

func chartPeriod(c *echo.Context) (string, error) {
	value := c.QueryParam("period")
	if value == "" {
		value = "24h"
	}

	if value != "24h" && value != "30d" {
		return "", echo.NewHTTPError(http.StatusBadRequest, "period must be 24h or 30d")
	}

	return value, nil
}

func nodeRuntimePeriod(c *echo.Context) (string, error) {
	value := c.QueryParam("period")
	if value == "" {
		value = "12h"
	}
	if value != "12h" && value != "24h" && value != "30d" {
		return "", echo.NewHTTPError(http.StatusBadRequest, "period must be 12h, 24h or 30d")
	}
	return value, nil
}

// @summary Traffic series
// @description Time-series traffic metrics for a cluster or site (period: 24h or 30d).
// @Tags analytics
func traffic(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		p, err := chartPeriod(c)
		if err != nil {
			return err
		}

		items, err := s.TrafficSeries(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
			c.QueryParam("node_id"),
			p,
		)
		if err != nil {
			return err
		}

		granularity := "hour"
		if p == "30d" {
			granularity = "day"
		}

		return types.JSON(c, http.StatusOK, trafficResponse{Period: p, Granularity: granularity, Series: items})
	}
}

func wafTraffic(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		p, err := chartPeriod(c)
		if err != nil {
			return err
		}
		items, err := s.WAFSeries(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
			p,
		)
		if err != nil {
			return err
		}
		granularity := "hour"
		if p == "30d" {
			granularity = "day"
		}
		return types.JSON(c, http.StatusOK, wafTrafficResponse{
			Period: p, Granularity: granularity, Series: items,
		})
	}
}

// @summary Ranking / distribution
// @description Rank or distribute traffic by dimension (period, sort, limit query params; node_id filter supported for 24h).
// @Tags analytics
func ranking(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		p, err := chartPeriod(c)
		if err != nil {
			return err
		}

		nodeID := c.QueryParam("node_id")
		if nodeID != "" && p == "30d" {
			return echo.NewHTTPError(http.StatusBadRequest, "node_id filter is only supported for the 24h period")
		}

		limit := 20
		if v, e := strconv.Atoi(c.QueryParam("limit")); e == nil && v > 0 && v <= 500 {
			limit = v
		}

		sortBy := c.QueryParam("sort")
		if sortBy == "" {
			sortBy = "requests"
		}
		if sortBy != "requests" && sortBy != "traffic" {
			return echo.NewHTTPError(http.StatusBadRequest, "sort must be requests or traffic")
		}

		items, err := s.Ranking(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
			nodeID,
			p,
			c.Param("dimension"),
			sortBy,
			limit,
		)
		if err != nil {
			if errors.Is(err, analytics.ErrInvalidDimension) {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid dimension")
			}
			return err
		}

		return types.JSON(c, http.StatusOK, items)
	}
}

// @summary Node runtime series
// @description Time-series node runtime metrics (optional node_id filter).
// @Tags analytics
func nodeRuntime(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		p, err := nodeRuntimePeriod(c)
		if err != nil {
			return err
		}

		items, err := s.NodeRuntime(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("node_id"),
			p,
		)
		if err != nil {
			return err
		}

		return types.JSON(c, http.StatusOK, nodeRuntimeResponse{Period: p, Series: items})
	}
}

func period(c *echo.Context) (time.Time, time.Time, error) {
	to := time.Now().UTC()
	from := to.Add(-24 * time.Hour)
	var err error

	if v := c.QueryParam("from"); v != "" {
		from, err = time.Parse(time.RFC3339, v)
		if err != nil {
			return from, to, err
		}
	}

	if v := c.QueryParam("to"); v != "" {
		to, err = time.Parse(time.RFC3339, v)
	}

	if err == nil {
		err = analytics.ValidateReportPeriod(from, to)
	}
	return from, to, err
}

// @summary Analytics summary
// @description Aggregate request/traffic summary for a time range (from/to).
// @Tags analytics
func summary(s *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		from, to, err := period(c)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid time range")
		}

		v, err := s.Summary(
			c.Request().Context(),
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
			from,
			to,
		)
		if err != nil {
			return err
		}

		return types.JSON(c, http.StatusOK, v)
	}
}

// @summary Top URLs or IPs
// @description Top ranked URLs or client IPs for a time range.
// @Tags analytics
func top(s *analytics.Store, dim string) echo.HandlerFunc {
	return func(c *echo.Context) error {
		from, to, err := period(c)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid time range")
		}

		limit := 20
		if v, e := strconv.Atoi(c.QueryParam("limit")); e == nil && v > 0 && v <= 100 {
			limit = v
		}

		items, err := s.Top(
			c.Request().Context(),
			dim,
			c.Param("cluster_id"),
			c.QueryParam("site_id"),
			from,
			to,
			limit,
		)
		if err != nil {
			return err
		}

		return types.JSON(c, http.StatusOK, items)
	}
}
