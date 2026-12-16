// Package metrics registers the Prometheus scrape endpoint.
package metrics

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/settings"
	"goveto-edge/internal/telemetry"
)

// Register requires a dedicated Prometheus bearer token, independent of cluster keys.
func Register(e *echo.Echo, load func(context.Context) (settings.MetricsConfig, error)) {
	scrape := echo.WrapHandler(telemetry.Handler())
	e.GET("/metrics", func(c *echo.Context) error {
		// Read the committed setting on each scrape so all replicas honor rotations.
		ctx, cancel := context.WithTimeout(c.Request().Context(), 3*time.Second)
		defer cancel()
		cfg, err := load(ctx)
		if err != nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "metrics settings unavailable")
		}
		if !cfg.Enabled {
			return echo.NewHTTPError(http.StatusNotFound, "not found")
		}
		token, ok := strings.CutPrefix(c.Request().Header.Get("Authorization"), "Bearer ")
		if !ok || !cfg.Accepts(token) {
			c.Response().Header().Set("WWW-Authenticate", "Bearer")
			return echo.NewHTTPError(http.StatusUnauthorized, "metrics bearer token required")
		}
		return scrape(c)
	})
}
