package adminsettings

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/analytics"
	"goveto-edge/internal/httpapi/metrics"
	"goveto-edge/internal/node"
	"goveto-edge/internal/releasecheck"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/testutil"
)

type testGatewayAddressAuthority struct {
	transactionStarted *bool
	prepared           bool
	published          string
}

func (a *testGatewayAddressAuthority) PrepareGatewayAddressUpdate(address string) (func(), error) {
	if *a.transactionStarted {
		return nil, errors.New("authority prepared after transaction started")
	}
	a.prepared = true
	return func() { a.published = address }, nil
}

type testGatewayAddressNotifier struct {
	transactionStarted *bool
	err                error
	address            string
}

func (n *testGatewayAddressNotifier) NotifyAuthorityUpdateTx(_ context.Context, _ *client.Client, address string) error {
	if !*n.transactionStarted {
		return errors.New("notification ran outside transaction")
	}
	n.address = address
	return n.err
}

func TestPersistAdminSettingsUpdatePublishesOnlyAfterSuccessfulCommit(t *testing.T) {
	for _, test := range []struct {
		name          string
		notifyErr     error
		wantPublished string
	}{
		{name: "commit", wantPublished: "new.example.com:9443"},
		{name: "rollback", notifyErr: errors.New("notify failed")},
	} {
		t.Run(test.name, func(t *testing.T) {
			transactionStarted := false
			authority := &testGatewayAddressAuthority{transactionStarted: &transactionStarted}
			notifier := &testGatewayAddressNotifier{transactionStarted: &transactionStarted, err: test.notifyErr}
			apply := func(_ context.Context, _ *settings.PreparedAdminSettingsUpdate, hook func(*client.Client) error) error {
				transactionStarted = true
				if hook != nil {
					return hook(nil)
				}
				return nil
			}
			err := persistAdminSettingsUpdate(
				context.Background(), nil, true, "new.example.com:9443", authority, notifier, apply,
			)
			if !errors.Is(err, test.notifyErr) {
				t.Fatalf("persistAdminSettingsUpdate() error = %v, want %v", err, test.notifyErr)
			}
			if !authority.prepared || notifier.address != "new.example.com:9443" {
				t.Fatalf("prepare/notify missing: authority=%+v notifier=%+v", authority, notifier)
			}
			if authority.published != test.wantPublished {
				t.Fatalf("published address = %q, want %q", authority.published, test.wantPublished)
			}
		})
	}
}

func TestAdminSettingsResponseDoesNotExposeOIDCSecret(t *testing.T) {
	encoded, err := json.Marshal(response{
		Authentication: authenticationResponse{
			Registration: registrationResponse{SecretConfigured: true},
			Providers:    []authenticationProviderResponse{{ClientSecretConfigured: true}},
		},
		JobRetention: settings.DefaultJobRetention,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"client_secret":`) {
		t.Fatalf("OIDC client secret field exposed in response: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"client_secret_configured":true`) {
		t.Fatalf("OIDC secret configuration state missing from response: %s", encoded)
	}
	if strings.Contains(string(encoded), `"captcha_secret":`) || !strings.Contains(string(encoded), `"captcha_secret_configured":true`) {
		t.Fatalf("CAPTCHA secret response is unsafe: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"job_retention":{"history_days":90,"versions_per_site":20}`) {
		t.Fatalf("job retention setting missing from response: %s", encoded)
	}
	if !strings.Contains(string(encoded), `"agent_auto_upgrade_enabled":false`) {
		t.Fatalf("agent auto-upgrade setting missing from response: %s", encoded)
	}
}

func TestBuildCaptchaConfigDoesNotReuseSecretAcrossProviders(t *testing.T) {
	current := settings.CaptchaConfig{
		Provider: settings.CaptchaProviderCloudflare, SiteKey: "old", SecretKey: "secret", SecretConfigured: true,
	}
	_, err := buildCaptchaConfig(registrationRequest{
		Enabled: true, CaptchaProvider: settings.CaptchaProviderRecaptcha, CaptchaSiteKey: "new",
	}, current)
	if err == nil {
		t.Fatal("provider change reused the existing CAPTCHA secret")
	}
	config, err := buildCaptchaConfig(registrationRequest{
		Enabled: true, CaptchaProvider: settings.CaptchaProviderRecaptcha,
		CaptchaSiteKey: "new", CaptchaSecret: "replacement",
	}, current)
	if err != nil || config.SecretKey != "replacement" {
		t.Fatalf("provider change with replacement secret failed: %#v, %v", config, err)
	}
}

func TestOIDCRuntimeEqualIgnoresStorageMetadata(t *testing.T) {
	left := settings.AuthProviderConfig{
		ID: "provider-1", Type: settings.AuthProviderOIDC,
		Enabled: true, ProviderName: "SSO", IssuerURL: "https://id.example.com",
		ClientID: "client", ClientSecret: "secret", ClientSecretValue: "ciphertext-a",
		RedirectURL: "https://control.example.com/callback", Scopes: []string{"openid", "email"},
	}
	right := left
	right.SecretConfigured = true
	right.ClientSecretValue = "ciphertext-b"
	if !authProviderRuntimeEqual(left, right) {
		t.Fatal("storage-only OIDC metadata was treated as a runtime configuration change")
	}
	right.ClientID = "other-client"
	if authProviderRuntimeEqual(left, right) {
		t.Fatal("OIDC client ID change was ignored")
	}
}

func TestBuildProviderConfigsPreservesExistingSecret(t *testing.T) {
	current := []settings.AuthProviderConfig{{
		ID: "provider-1", Type: settings.AuthProviderOIDC, Enabled: true,
		ProviderName: "Google", IssuerURL: "https://accounts.google.com",
		ClientID: "client", ClientSecret: "existing-secret",
		RedirectURL: "https://control.example.com/callback", Scopes: []string{"openid", "email", "profile"},
	}}
	inputs := []authenticationProviderRequest{{
		ID: "provider-1", Type: settings.AuthProviderOIDC, Enabled: true,
		ProviderName: "Google", IssuerURL: "https://accounts.google.com",
		ClientID: "client", RedirectURL: "https://control.example.com/callback",
	}}
	runtime, stored, err := buildProviderConfigs(inputs, current)
	if err != nil {
		t.Fatal(err)
	}
	if runtime[0].ClientSecret != "existing-secret" {
		t.Fatal("existing secret was not available for validation")
	}
	if stored[0].ClientSecret != "" {
		t.Fatal("unchanged secret was included in the stored provider request")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

func TestCheckUpdateEndpointPassesRefreshQuery(t *testing.T) {
	hits := 0
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hits++
			rec := httptest.NewRecorder()
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.WriteString(`{"tag_name":"v0.2.0","html_url":"https://github.com/goveto-labs/goveto-edge/releases/tag/v0.2.0"}`)
			return rec.Result(), nil
		}),
	}

	checker := releasecheck.NewChecker(releasecheck.Options{
		APIURL:         "https://api.github.test/repos/goveto-labs/goveto-edge/releases/latest",
		CurrentVersion: func() string { return "v0.1.0" },
		HTTPClient:     client,
	})

	e := echo.New()
	e.GET("/api/v1/admin/update-check", checkUpdate(checker))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/update-check", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"update_available":true`) {
		t.Fatalf("unexpected response: status=%d body=%s", rec.Code, rec.Body.String())
	}

	reqCached := httptest.NewRequest(http.MethodGet, "/api/v1/admin/update-check", nil)
	recCached := httptest.NewRecorder()
	e.ServeHTTP(recCached, reqCached)
	if hits != 1 {
		t.Fatalf("expected cached check (hits=%d)", hits)
	}

	reqRefresh := httptest.NewRequest(http.MethodGet, "/api/v1/admin/update-check?refresh=1", nil)
	recRefresh := httptest.NewRecorder()
	e.ServeHTTP(recRefresh, reqRefresh)
	if hits != 2 {
		t.Fatalf("expected forced refresh (hits=%d)", hits)
	}
}

func TestTestLogServerEndpointValidation(t *testing.T) {
	e := echo.New()
	store := analytics.NewStore(nil, 0)
	e.POST("/api/v1/admin/settings/log-server/test", testLogServer(nil, store))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/admin/settings/log-server/test", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when nothing configured, got %d (%s)", rec.Code, rec.Body.String())
	}

	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/admin/settings/log-server/test", strings.NewReader(`{"database_secret":"postgres://user:hidden@host/db"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	recBad := httptest.NewRecorder()
	e.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest || strings.Contains(recBad.Body.String(), "hidden") {
		t.Fatalf("expected sanitized 400 error, got %d (%s)", recBad.Code, recBad.Body.String())
	}
}

func TestLogRetentionRejectsInvalidUpdates(t *testing.T) {
	cipher, err := node.NewCredentialCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	e.PUT("/", updateLogServer(nil, cipher, analytics.NewStore(nil, 0)))
	for _, body := range []string{
		`{}`,
		`{"default_retention_days":0}`,
		`{"external_retention_days":3651}`,
		`{"default_retention_days":2.5}`,
		`{"remove":true,"external_retention_days":30}`,
		`{"default_retention_days":7,"external_retention_days":30}`,
		`{"database_secret":"invalid","default_retention_days":7}`,
	} {
		req := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s returned %d, want 400", body, rec.Code)
		}
	}
}

func TestMetricsSettingsTakeEffectWithoutRestart(t *testing.T) {
	db := testutil.Database(t)
	store := settings.New(db, nil)
	const address = "edge.example.test:8443"
	if err := store.SetAgentGatewayPublicAddress(t.Context(), address); err != nil {
		t.Fatal(err)
	}
	e := echo.New()
	e.GET("/settings", get(store, nil))
	e.PUT("/settings", update(store, nil, nil, nil, nil))
	metrics.Register(e, settings.New(db, nil).Metrics)
	scrape := func(token string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		e.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("scrape status %d, want %d", w.Code, want)
		}
	}
	save := func(enabled *bool, token string, want int) {
		t.Helper()
		input := updateRequest{
			AgentGatewayPublicAddress: address, JobRetention: settings.DefaultJobRetention,
			Authentication: authenticationRequest{LocalLoginEnabled: true},
			MetricsEnabled: enabled, MetricsToken: token,
		}
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPut, "/settings", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		e.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("save status %d, want %d: %s", w.Code, want, w.Body.String())
		}
		if want != 200 {
			return
		}
		cfg, err := store.Metrics(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if token != "" && strings.Contains(cfg.TokenHash, token) {
			t.Fatal("token stored in plaintext")
		}
		for _, method := range []string{"PUT", "GET"} {
			if method == "GET" {
				w = httptest.NewRecorder()
				e.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
			}
			var result struct {
				Data response `json:"data"`
			}
			if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Data.RestartRequired || result.Data.MetricsEnabled != cfg.Enabled || !result.Data.MetricsTokenConfigured {
				t.Fatalf("incorrect %s settings status", method)
			}
			if strings.Contains(w.Body.String(), cfg.TokenHash) || (token != "" && strings.Contains(w.Body.String(), token)) {
				t.Fatalf("%s exposed metrics credentials", method)
			}
		}
	}
	on, off := true, false
	scrape("first-token", 404)
	save(&on, "", 400)
	save(&on, "bad token", 400)
	scrape("first-token", 404)
	save(&on, "first-token", 200)
	scrape("first-token", 200)
	save(nil, "second-token", 200)
	scrape("first-token", 401)
	scrape("second-token", 200)
	save(&off, "", 200)
	scrape("second-token", 404)
	save(&on, "", 200)
	scrape("second-token", 200)
}
