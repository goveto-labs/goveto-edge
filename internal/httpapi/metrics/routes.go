// Package metrics registers the Prometheus scrape endpoint.
package metrics

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/telemetry"
)

// Register requires a dedicated Prometheus bearer token, independent of cluster keys.
func Register(e *echo.Echo) {
	token := strings.TrimSpace(os.Getenv("METRICS_TOKEN"))
	scrape := echo.WrapHandler(telemetry.Handler())
	e.GET("/metrics", func(c *echo.Context) error {
		if token == "" {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "metrics authentication is not configured")
		}
		if subtle.ConstantTimeCompare([]byte(c.Request().Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			c.Response().Header().Set("WWW-Authenticate", "Bearer")
			return echo.NewHTTPError(http.StatusUnauthorized, "metrics bearer token required")
		}
		return scrape(c)
	})
}
