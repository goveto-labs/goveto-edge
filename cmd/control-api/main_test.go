package main

import (
	"bytes"
	"log"
	"log/slog"
	"runtime"
	"strings"
	"testing"

	"goveto-edge/internal/buildinfo"
	"goveto-edge/internal/config"
)

func TestWriteBanner(t *testing.T) {
	prevVersion := buildinfo.Version
	buildinfo.Version = "v1.2.3"
	t.Cleanup(func() { buildinfo.Version = prevVersion })

	var out bytes.Buffer
	cfg := config.Config{
		AppEnv:           "production",
		HTTPHost:         "0.0.0.0",
		HTTPPort:         8080,
		AgentGatewayHost: "0.0.0.0",
		AgentGatewayPort: 8443,
	}
	writeBanner(&out, &cfg)

	text := out.String()
	for _, want := range []string{
		"███",
		"Version  : v1.2.3",
		"Runtime  : " + runtime.Version() + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")",
		"Env      : production",
		"Listen   : http=0.0.0.0:8080  gateway=0.0.0.0:8443",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("banner output missing %q:\n%s", want, text)
		}
	}
}

func TestConfigureLoggingProductionSilencesRuntimeLogs(t *testing.T) {
	prevSlog := slog.Default()
	prevLogOut := log.Writer()
	t.Cleanup(func() {
		slog.SetDefault(prevSlog)
		log.SetOutput(prevLogOut)
	})

	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	log.SetOutput(&buf)

	configureBootLogging("development")
	configureRuntimeLogging("development")
	slog.Info("dev-info")
	if !strings.Contains(buf.String(), "dev-info") {
		t.Fatalf("expected development logs to emit, got %q", buf.String())
	}

	buf.Reset()
	configureBootLogging("production")
	slog.Info("prod-boot-info")
	slog.Warn("prod-boot-warn")
	if buf.Len() != 0 {
		t.Fatalf("expected production boot logging to suppress info/warn, got %q", buf.String())
	}

	var runtimeBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&runtimeBuf, nil)))
	log.SetOutput(&runtimeBuf)

	configureRuntimeLogging("PRODUCTION")
	slog.Info("prod-runtime-info")
	slog.Warn("prod-runtime-warn")
	slog.Error("prod-runtime-error")
	log.Print("prod-stdlib-log")
	if runtimeBuf.Len() != 0 {
		t.Fatalf("expected production runtime logging to be discarded, got %q", runtimeBuf.String())
	}
}
