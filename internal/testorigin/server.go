// Package testorigin creates local origin fixtures for edge integration tests.
package testorigin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"goveto-edge/caddy/origingovernance"
)

func NewUnstartedServer(t testing.TB, handler http.Handler) *httptest.Server {
	server := httptest.NewUnstartedServer(handler)
	t.Cleanup(origingovernance.RegisterTestOrigin(server.Listener))
	return server
}

func NewServer(t testing.TB, handler http.Handler) *httptest.Server {
	server := NewUnstartedServer(t, handler)
	server.Start()
	return server
}
