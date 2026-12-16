package edgeprotocol

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestSiteConfigValidateRequiredFields(t *testing.T) {
	if err := (SiteConfig{}).Validate(); err == nil {
		t.Fatal("expected required fields error")
	}
}

func TestSiteConfigValidatePortsAndRedirect(t *testing.T) {
	config := SiteConfig{
		SiteID:  "site",
		Version: 1,
		Domains: []string{"example.com"},
		Listener: ListenerConfig{
			HTTPEnabled:         true,
			HTTPPort:            0,
			HTTPSEnabled:        true,
			HTTPSPort:           443,
			RedirectHTTPToHTTPS: true,
		},
		Certificates: []CertificateConfig{{CertificatePEM: "c", PrivateKeyPEM: "k"}},
		Origins:      []OriginConfig{{Protocol: "http", Address: "origin:80"}},
	}
	if err := config.Validate(); err == nil {
		t.Fatal("expected invalid HTTP port")
	}
	config.Listener.HTTPPort = 80
	config.Listener.HTTPEnabled = false
	if err := config.Validate(); err == nil {
		t.Fatal("expected redirect requires both protocols")
	}
}

func TestSiteConfigValidateHTTPSRequiresCertificate(t *testing.T) {
	config := SiteConfig{
		SiteID:   "site",
		Version:  1,
		Domains:  []string{"example.com"},
		Listener: ListenerConfig{HTTPSEnabled: true, HTTPSPort: 443},
		Origins:  []OriginConfig{{Protocol: "https", Address: "origin:443"}},
	}
	if err := config.Validate(); err == nil {
		t.Fatal("expected certificate requirement")
	}
}

func TestSiteConfigValidateSchedulerAndOrigin(t *testing.T) {
	config := SiteConfig{
		SiteID:    "site",
		Version:   1,
		Domains:   []string{"example.com"},
		Listener:  ListenerConfig{HTTPEnabled: true, HTTPPort: 80},
		Origins:   []OriginConfig{{Protocol: "ftp", Address: "origin:21"}},
		Scheduler: "weird",
	}
	if err := config.Validate(); err == nil {
		t.Fatal("expected invalid origin protocol")
	}
	config.Origins[0].Protocol = "http"
	if err := config.Validate(); err == nil {
		t.Fatal("expected unsupported scheduler")
	}
	config.Scheduler = "round_robin"
	if err := config.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

func TestSiteConfigValidateMixedOrigins(t *testing.T) {
	config := SiteConfig{
		SiteID:   "site",
		Version:  1,
		Domains:  []string{"example.com"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: 80},
		Origins: []OriginConfig{
			{Protocol: "http", Address: "a:80"},
			{Protocol: "https", Address: "b:443"},
		},
	}
	if err := config.Validate(); err == nil {
		t.Fatal("expected mixed origin rejection")
	}
}

func TestParseOriginPolicyUsesGovernanceAsSingleSource(t *testing.T) {
	governance := json.RawMessage(`{
		"timeout_ms":1,
		"passive_health":{"enabled":true,"max_fails":5},
		"transport":{"ip_version":"ipv4","tls_server_name":"origin.internal"},
		"retry":{"retries":4,"try_duration_ms":8000,"try_interval_ms":400}
	}`)
	policy, err := ParseOriginPolicy(governance)
	if err != nil {
		t.Fatal(err)
	}
	if policy.TimeoutMS != 1 || len(policy.Headers) != 0 {
		t.Fatalf("governance was not decoded directly: %#v", policy)
	}
	if policy.PassiveHealth.FailDurationMS != 30000 {
		t.Fatalf("missing governance defaults: %#v", policy)
	}
	if policy.Transport.IPVersion != "ipv4" || policy.Transport.TLSServerName != "origin.internal" || policy.Retry.Retries != 4 {
		t.Fatalf("transport/retry policy lost: %#v", policy)
	}
}

func TestValidateOriginPolicyRejectsUnsafeValues(t *testing.T) {
	policy := DefaultOriginPolicy()
	policy.Transport.IPVersion = "prefer_magic"
	if err := ValidateOriginPolicy(policy); err == nil {
		t.Fatal("invalid IP policy was accepted")
	}
	policy = DefaultOriginPolicy()
	policy.Transport.TLSClientCertificatePEM = "certificate"
	if err := ValidateOriginPolicy(policy); err == nil {
		t.Fatal("incomplete mTLS pair was accepted")
	}
	policy = DefaultOriginPolicy()
	policy.Headers = map[string][]string{"Bad Header": {"value"}}
	if err := ValidateOriginPolicy(policy); err == nil {
		t.Fatal("invalid origin header was accepted")
	}
}

func TestDefaultOriginPolicyUsesResponseStatusFailover(t *testing.T) {
	policy := DefaultOriginPolicy()
	if !policy.PassiveHealth.Enabled {
		t.Fatal("passive health must remain enabled")
	}
	if !reflect.DeepEqual(policy.PassiveHealth.UnhealthyStatus, []int{502, 503, 504}) || policy.PassiveHealth.UnhealthyLatencyMS != 0 {
		t.Fatalf("unexpected passive health defaults: %#v", policy.PassiveHealth)
	}
	if policy.Transport.MaxConnsPerHost != 0 || policy.Transport.KeepAliveMaxIdleConnsPerHost != 128 ||
		policy.Transport.KeepAliveIdleTimeoutMS != 120000 {
		t.Fatalf("unexpected default origin connection pool: %#v", policy.Transport)
	}
}

func TestNormalizeAndValidateOriginConnectionPool(t *testing.T) {
	policy := DefaultOriginPolicy()
	policy.Transport.MaxConnsPerHost = 0
	policy.Transport.KeepAliveMaxIdleConnsPerHost = 0
	policy.Transport.KeepAliveIdleTimeoutMS = 0
	policy = NormalizeOriginPolicy(policy)
	if policy.Transport.MaxConnsPerHost != 0 || policy.Transport.KeepAliveMaxIdleConnsPerHost != 128 ||
		policy.Transport.KeepAliveIdleTimeoutMS != 120000 {
		t.Fatalf("connection pool defaults were not restored: %#v", policy.Transport)
	}
	policy.Transport.MaxConnsPerHost = 64
	policy.Transport.KeepAliveMaxIdleConnsPerHost = 65
	if err := ValidateOriginPolicy(policy); err == nil {
		t.Fatal("idle connection pool larger than connection cap was accepted")
	}
}

func TestOriginIdleLimitDefaultsToConnectionCap(t *testing.T) {
	for _, tc := range []struct{ maxConns, idle, want int }{
		{0, 0, 128}, {1, 0, 1}, {64, 0, 64}, {128, 0, 128}, {256, 0, 128}, {64, 16, 16}, {256, 200, 200},
	} {
		policy := NormalizeOriginPolicy(OriginPolicyConfig{Transport: OriginTransportConfig{
			MaxConnsPerHost: tc.maxConns, KeepAliveMaxIdleConnsPerHost: tc.idle,
		}})
		if err := ValidateOriginPolicy(policy); err != nil || policy.Transport.KeepAliveMaxIdleConnsPerHost != tc.want {
			t.Errorf("max=%d idle=%d: got %d, want %d, validation: %v", tc.maxConns, tc.idle, policy.Transport.KeepAliveMaxIdleConnsPerHost, tc.want, err)
		}
	}
}

func TestParseOriginPolicyDistinguishesOmittedAndExplicitIdleLimit(t *testing.T) {
	policy, err := ParseOriginPolicy(json.RawMessage(`{"transport":{"max_conns_per_host":64}}`))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Transport.KeepAliveMaxIdleConnsPerHost != 64 || !policy.PassiveHealth.Enabled {
		t.Fatalf("unexpected defaults: %+v", policy)
	}
	if _, err := ParseOriginPolicy(json.RawMessage(`{"transport":{"max_conns_per_host":64,"keep_alive_max_idle_conns_per_host":128}}`)); err == nil {
		t.Fatal("explicit idle limit above connection cap was accepted")
	}
}

func TestNormalizeOriginPolicyPreservesResponseBasedHealthFailures(t *testing.T) {
	policy := DefaultOriginPolicy()
	policy.PassiveHealth.UnhealthyStatus = []int{404, 500, 503}
	policy.PassiveHealth.UnhealthyLatencyMS = 2500
	policy.PassiveHealth.UnhealthyRequestCount = 64
	policy = NormalizeOriginPolicy(policy)
	if !reflect.DeepEqual(policy.PassiveHealth.UnhealthyStatus, []int{404, 500, 503}) ||
		policy.PassiveHealth.UnhealthyLatencyMS != 2500 || policy.PassiveHealth.UnhealthyRequestCount != 64 {
		t.Fatalf("response health did not survive normalization: %#v", policy.PassiveHealth)
	}
}

func TestNormalizeOriginPolicyRestoresDefaultUnhealthyStatuses(t *testing.T) {
	policy := DefaultOriginPolicy()
	policy.PassiveHealth.UnhealthyStatus = nil
	policy = NormalizeOriginPolicy(policy)
	if !reflect.DeepEqual(policy.PassiveHealth.UnhealthyStatus, []int{502, 503, 504}) {
		t.Fatalf("unhealthy statuses=%v", policy.PassiveHealth.UnhealthyStatus)
	}
}

func TestPurgeRequestValidate(t *testing.T) {
	valid := []PurgeRequest{
		{SiteID: "site", Type: "URL", Values: []string{"/index.html"}},
		{SiteID: "site", Type: "PREFIX", Values: []string{"/assets/"}},
		{SiteID: "site", Type: "TAG", Values: []string{"product-42"}},
		{SiteID: "site", Type: "ALL"},
	}
	for _, request := range valid {
		if err := request.Validate(); err != nil {
			t.Fatalf("Validate(%+v): %v", request, err)
		}
	}
	invalid := []PurgeRequest{{Type: "ALL"}, {SiteID: "site", Type: "URL"}, {SiteID: "site", Type: "ALL", Values: []string{"unexpected"}}, {SiteID: "site", Type: "UNKNOWN"}}
	for _, request := range invalid {
		if err := request.Validate(); err == nil {
			t.Fatalf("Validate(%+v) unexpectedly succeeded", request)
		}
	}
}
