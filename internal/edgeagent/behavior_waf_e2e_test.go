package edgeagent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

func TestBehaviorWAFBuiltinActionsBodyGeoIPAndCaptcha(t *testing.T) {
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":       r.URL.Path,
			"request_id": r.Header.Get("X-Request-Id"),
			"waf_tags":   r.Header.Get("X-Goveto-WAF-Tags"),
			"waf_spoof":  r.Header.Get("X-Goveto-WAF-Spoof"),
			"body_len":   len(body),
			"body_tail":  tailString(string(body), 16),
		})
	}))
	defer origin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)

	// Install managed GeoIP database at manager.geoIPPath for COUNTRY / REGION rules.
	geoSrc := filepath.Join("..", "testdata", "GeoIP2-City-Test.mmdb")
	geoBytes, err := os.ReadFile(geoSrc)
	if err != nil {
		t.Fatalf("read GeoIP test db: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(manager.geoIPPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager.geoIPPath, geoBytes, 0600); err != nil {
		t.Fatal(err)
	}

	challengeSecret := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("S"), 32))
	var version uint64

	applyWAF := func(wp policy.WAFPolicy, withSecret bool) {
		t.Helper()
		version++
		wafMap := toMap(t, wp)
		if withSecret {
			wafMap["challenge_secret"] = challengeSecret
		}
		site := SiteConfig{
			SiteID:   "site-waf-behavior",
			Version:  version,
			Domains:  []string{"waf.example.test"},
			Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
			WAF:      wafMap,
		}
		if err := manager.ApplySite(site); err != nil {
			t.Fatalf("apply WAF v%d: %v", version, err)
		}
	}

	t.Run("default_builtin_rules_xss_sqli_traversal_sensitive_dir", func(t *testing.T) {
		wp := policy.DefaultClusterWAFPolicy()
		// Keep built-in rules local so CC rule doesn't depend on Redis here.
		for si := range wp.RuleSets {
			for ri := range wp.RuleSets[si].Rules {
				if wp.RuleSets[si].Rules[ri].Type == policy.WAFRuleTypeRateLimit {
					wp.RuleSets[si].Rules[ri].Backend = "LOCAL"
				}
			}
		}
		applyWAF(wp, false)

		cases := []struct {
			name   string
			method string
			path   string
			ct     string
			body   string
			wantID string
		}{
			{"xss_query", http.MethodGet, "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", "", "", "builtin-xss-query"},
			{"xss_body_json", http.MethodPost, "/comment", "application/json", `{"text":"<img onerror=alert(1)>"}`, "builtin-xss-body"},
			{"sqli_query", http.MethodGet, "/users?id=1+UNION+SELECT+password+FROM+users", "", "", "builtin-sql-query"},
			{"sqli_body_form", http.MethodPost, "/login", "application/x-www-form-urlencoded", "user=admin&pass=' OR '1'='1", "builtin-sql-body"},
			{"path_traversal", http.MethodGet, "/files/..%2f..%2fetc/passwd", "", "", "builtin-path-traversal-target"},
			{"sensitive_git", http.MethodGet, "/.git/config", "", "", "builtin-sensitive-directories-path"},
			{"sensitive_env", http.MethodGet, "/app/.env", "", "", "builtin-sensitive-directories-path"},
		}
		for _, tc := range cases {
			hdr := http.Header{}
			if tc.ct != "" {
				hdr.Set("Content-Type", tc.ct)
			}
			var rawBody []byte
			if tc.body != "" {
				rawBody = []byte(tc.body)
			}
			resp := requestEdgeRaw(t, port, "waf.example.test", tc.method, tc.path, hdr, rawBody)
			if resp.status != http.StatusForbidden || resp.header.Get("X-Goveto-WAF-Rule") != tc.wantID {
				t.Fatalf("%s: status=%d rule=%q want 403 %q", tc.name, resp.status, resp.header.Get("X-Goveto-WAF-Rule"), tc.wantID)
			}
		}

		// Clean request passes & receives canonical UUID X-Request-Id
		okResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/clean?q=hello", http.Header{
			"X-Request-Id": {"not-a-uuid"},
		}, nil)
		if okResp.status != http.StatusOK {
			t.Fatalf("clean request status=%d", okResp.status)
		}
		if _, err := uuid.Parse(okResp.header.Get("X-Request-Id")); err != nil {
			t.Fatalf("invalid normalized X-Request-Id %q: %v", okResp.header.Get("X-Request-Id"), err)
		}
	})

	t.Run("actions_allow_tag_redirect_showpage_trusted_proxy_geoip_and_spoof_strip", func(t *testing.T) {
		wp := policy.WAFPolicy{
			Enabled:           true,
			TrustedProxyChain: true,
			TrustedProxies:    []string{"127.0.0.1/32"},
			RuleSets: []policy.WAFRuleSet{{
				ID: "custom", Name: "Custom", Enabled: true,
				Rules: []policy.WAFRule{
					{
						ID: "tag-vip", Name: "Tag VIP", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{{Field: "HEADER", FieldName: "X-Role", Operator: "EQUALS", Value: "vip"}},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionTag, Tag: "vip-user"},
					},
					{
						ID: "allow-health", Name: "Allow Health", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/health"}},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionAllow},
					},
					{
						ID: "cidr-block", Name: "Block CIDR", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{{Field: "CLIENT_IP", Operator: "CIDR", Values: []string{"198.51.100.0/24"}}},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionShowPage, StatusCode: http.StatusForbidden, Response: policy.WAFResponse{Type: policy.WAFResponseJSON, Body: `{"blocked":"cidr"}`}},
					},
					{
						ID: "geo-block", Name: "Block GB-ENG", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{
								{Field: "COUNTRY", Operator: "EQUALS", Value: "GB"},
								{Field: "REGION", Operator: "EQUALS", Value: "GB-ENG"},
							},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionShowPage, StatusCode: http.StatusUnavailableForLegalReasons, Response: policy.WAFResponse{Type: policy.WAFResponseText, Body: "geo restricted"}},
					},
					{
						ID: "redirect-old", Name: "Redirect", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "PREFIX", Value: "/legacy"}},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionRedirect, RedirectURL: "https://waf.example.test/new", RedirectStatus: http.StatusFound},
					},
					{
						ID: "show-html", Name: "Show HTML", Enabled: true, Type: policy.WAFRuleTypeMatch,
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
							Operator: "AND", Conditions: []policy.WAFCondition{{Field: "COOKIE", FieldName: "deny", Operator: "EQUALS", Value: "1"}},
						}}},
						Action: policy.WAFAction{Type: policy.WAFActionShowPage, StatusCode: http.StatusForbidden, Response: policy.WAFResponse{Type: policy.WAFResponseHTML, Body: "<b>Denied</b>"}},
					},
				},
			}},
		}
		applyWAF(wp, false)

		// ALLOW short-circuits even when client IP is in blocked CIDR!
		allowResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/health", http.Header{
			"X-Forwarded-For":    {"198.51.100.42"},
			"X-Role":             {"vip"},
			"X-Goveto-WAF-Spoof": {"evil"},
		}, nil)
		if allowResp.status != http.StatusOK || allowResp.header.Get("X-Goveto-WAF") != "ALLOW" {
			t.Fatalf("ALLOW short-circuit failed: status=%d headers=%v", allowResp.status, allowResp.header)
		}
		var echoed map[string]any
		if err := json.Unmarshal(allowResp.body, &echoed); err != nil {
			t.Fatal(err)
		}
		if echoed["waf_tags"] != "vip-user" || echoed["waf_spoof"] != "" {
			t.Fatalf("TAG forwarding or spoofing strip failed: %+v", echoed)
		}

		// CIDR + JSON SHOW_PAGE
		cidrResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/data", http.Header{
			"X-Forwarded-For": {"198.51.100.99"},
		}, nil)
		if cidrResp.status != http.StatusForbidden || string(cidrResp.body) != `{"blocked":"cidr"}` ||
			!strings.Contains(cidrResp.header.Get("Content-Type"), "application/json") {
			t.Fatalf("CIDR JSON show_page failed: status=%d ct=%q body=%q", cidrResp.status, cidrResp.header.Get("Content-Type"), cidrResp.body)
		}

		// GeoIP COUNTRY + REGION + TEXT SHOW_PAGE
		geoResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/data", http.Header{
			"X-Forwarded-For": {"81.2.69.160"},
		}, nil)
		if geoResp.status != http.StatusUnavailableForLegalReasons || string(geoResp.body) != "geo restricted" {
			t.Fatalf("GeoIP rule failed: status=%d body=%q", geoResp.status, geoResp.body)
		}

		// REDIRECT action
		redirResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/legacy/path", nil, nil)
		if redirResp.status != http.StatusFound || redirResp.header.Get("Location") != "https://waf.example.test/new" {
			t.Fatalf("WAF REDIRECT failed: status=%d loc=%q", redirResp.status, redirResp.header.Get("Location"))
		}

		// COOKIE + HTML SHOW_PAGE
		htmlResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/data", http.Header{"Cookie": {"deny=1"}}, nil)
		if htmlResp.status != http.StatusForbidden || string(htmlResp.body) != "<b>Denied</b>" ||
			!strings.Contains(htmlResp.header.Get("Content-Type"), "text/html") {
			t.Fatalf("HTML show_page failed: status=%d ct=%q body=%q", htmlResp.status, htmlResp.header.Get("Content-Type"), htmlResp.body)
		}
	})

	t.Run("body_inspection_multipart_partial_stream_block_413_and_encoded_415", func(t *testing.T) {
		bodyRule := policy.WAFRule{
			ID: "block-bad-body", Name: "Block bad body", Enabled: true, Type: policy.WAFRuleTypeMatch,
			Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
				Operator: "AND", Conditions: []policy.WAFCondition{
					{Field: "BODY", Operator: "CONTAINS", Value: "FORBIDDEN_MARKER"},
				},
			}}},
			Action: policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusForbidden},
		}

		// Mode 1: PARTIAL with 64-byte inspect limit
		applyWAF(policy.WAFPolicy{
			Enabled:               true,
			BodyInspectLimitBytes: 64,
			BodyOverLimitAction:   policy.WAFBodyOverLimitPartial,
			RuleSets:              []policy.WAFRuleSet{{ID: "body", Name: "Body", Enabled: true, Rules: []policy.WAFRule{bodyRule}}},
		}, false)

		// Unsupported Content-Encoding: gzip -> 415
		r415 := requestEdgeRaw(t, port, "waf.example.test", http.MethodPost, "/upload", http.Header{
			"Content-Encoding": {"gzip"},
			"Content-Type":     {"text/plain"},
		}, []byte("compressed-data"))
		if r415.status != http.StatusUnsupportedMediaType || r415.header.Get("X-Goveto-WAF-Rule") != "request-body-encoding" {
			t.Fatalf("expected 415 on encoded body: status=%d headers=%v", r415.status, r415.header)
		}

		// Multipart filename matching BODY rule -> 403
		var mp bytes.Buffer
		mw := multipart.NewWriter(&mp)
		fw, _ := mw.CreateFormFile("file", "FORBIDDEN_MARKER.txt")
		_, _ = fw.Write([]byte("ok"))
		_ = mw.Close()
		// Keep under 64? Multipart overhead is >64 bytes, so test small multipart with larger limit or marker in prefix.
		// Actually test PARTIAL streaming first: 200-byte clean body passes COMPLETELY intact to origin!
		largeBody := append(bytes.Repeat([]byte("A"), 184), []byte("TAIL_END_1234567")...)
		rPartial := requestEdgeRaw(t, port, "waf.example.test", http.MethodPost, "/upload", http.Header{
			"Content-Type": {"text/plain"},
		}, largeBody)
		if rPartial.status != http.StatusOK {
			t.Fatalf("PARTIAL large body status=%d", rPartial.status)
		}
		var echoed struct {
			BodyLen  int    `json:"body_len"`
			BodyTail string `json:"body_tail"`
		}
		if err := json.Unmarshal(rPartial.body, &echoed); err != nil {
			t.Fatal(err)
		}
		if echoed.BodyLen != len(largeBody) || echoed.BodyTail != "TAIL_END_1234567" {
			t.Fatalf("PARTIAL body truncated or corrupted: len=%d (want %d) tail=%q", echoed.BodyLen, len(largeBody), echoed.BodyTail)
		}

		// Mode 2: BLOCK with 64-byte inspect limit -> oversized body returns 413
		applyWAF(policy.WAFPolicy{
			Enabled:               true,
			BodyInspectLimitBytes: 64,
			BodyOverLimitAction:   policy.WAFBodyOverLimitBlock,
			RuleSets:              []policy.WAFRuleSet{{ID: "body", Name: "Body", Enabled: true, Rules: []policy.WAFRule{bodyRule}}},
		}, false)
		r413 := requestEdgeRaw(t, port, "waf.example.test", http.MethodPost, "/upload", http.Header{
			"Content-Type": {"text/plain"},
		}, largeBody)
		if r413.status != http.StatusRequestEntityTooLarge || r413.header.Get("X-Goveto-WAF-Rule") != "request-body-limit" {
			t.Fatalf("BLOCK over-limit expected 413, got status=%d headers=%v", r413.status, r413.header)
		}

		// Mode 3: Multipart inspection with standard limit
		applyWAF(policy.WAFPolicy{
			Enabled:               true,
			BodyInspectLimitBytes: 4096,
			BodyOverLimitAction:   policy.WAFBodyOverLimitBlock,
			RuleSets:              []policy.WAFRuleSet{{ID: "body", Name: "Body", Enabled: true, Rules: []policy.WAFRule{bodyRule}}},
		}, false)
		rMP := requestEdgeRaw(t, port, "waf.example.test", http.MethodPost, "/upload", http.Header{
			"Content-Type": {mw.FormDataContentType()},
		}, mp.Bytes())
		if rMP.status != http.StatusForbidden {
			t.Fatalf("multipart filename marker should be blocked (403), got %d", rMP.status)
		}
	})

	t.Run("pow_scrypt_captcha_full_solve_clearance_and_bot_rejection", func(t *testing.T) {
		applyWAF(policy.WAFPolicy{
			Enabled:           true,
			TrustedProxyChain: true,
			TrustedProxies:    []string{"127.0.0.1/32"},
			RuleSets: []policy.WAFRuleSet{{
				ID: "challenge", Name: "Challenge", Enabled: true,
				Rules: []policy.WAFRule{{
					ID: "pow-gate", Name: "PoW Gate", Enabled: true, Type: policy.WAFRuleTypeMatch,
					Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{
						Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "PREFIX", Value: "/protected"}},
					}}},
					Action: policy.WAFAction{Type: policy.WAFActionCaptcha},
				}},
			}},
		}, true)

		ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
		clientHdr := http.Header{
			"User-Agent":      {ua},
			"Accept-Language": {"en-US,en;q=0.9"},
			"X-Forwarded-For": {"203.0.113.10"},
		}

		// 1. Initial request receives 503 CAPTCHA challenge page + CSP header
		c1 := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/protected/doc?k=1", clientHdr, nil)
		if c1.status != http.StatusServiceUnavailable || c1.header.Get("X-Goveto-WAF") != "CAPTCHA" ||
			c1.header.Get("Content-Security-Policy") == "" {
			t.Fatalf("CAPTCHA challenge page unexpected: status=%d headers=%v", c1.status, c1.header)
		}
		token, claim := extractCaptchaToken(t, string(c1.body))

		// 2. Submitting solved PoW with webdriver=true must be rejected!
		botProof := solvePoWChallenge(t, claim, ua, func(env *behaviorBrowserEnv) {
			env.Webdriver = true
		})
		botURL := "/protected/doc?k=1&__goveto_challenge=" + url.QueryEscape(token) + "&__goveto_proof=" + url.QueryEscape(botProof)
		botResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, botURL, clientHdr, nil)
		if botResp.status != http.StatusServiceUnavailable || botResp.header.Get("X-Goveto-WAF-Challenge") != "rejected" {
			t.Fatalf("bot environment should be rejected: status=%d challenge=%q", botResp.status, botResp.header.Get("X-Goveto-WAF-Challenge"))
		}

		// 3. Submitting valid PoW + clean browser environment -> 303 See Other + clearance cookie
		goodProof := solvePoWChallenge(t, claim, ua, nil)
		goodURL := "/protected/doc?k=1&__goveto_challenge=" + url.QueryEscape(token) + "&__goveto_proof=" + url.QueryEscape(goodProof)
		passResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, goodURL, clientHdr, nil)
		if passResp.status != http.StatusSeeOther || passResp.header.Get("Location") != "/protected/doc?k=1" {
			t.Fatalf("valid PoW solution failed: status=%d loc=%q headers=%v", passResp.status, passResp.header.Get("Location"), passResp.header)
		}
		setCookies := passResp.header.Values("Set-Cookie")
		if len(setCookies) == 0 || !strings.Contains(setCookies[0], "__goveto_waf_") {
			t.Fatalf("expected clearance cookie, got Set-Cookie=%v", setCookies)
		}
		cookiePair := strings.Split(setCookies[0], ";")[0]

		// 4. Re-request with clearance cookie -> 200 CAPTCHA-PASS reaching origin
		clearedHdr := clientHdr.Clone()
		clearedHdr.Set("Cookie", cookiePair)
		finalResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/protected/doc?k=1", clearedHdr, nil)
		if finalResp.status != http.StatusOK || finalResp.header.Get("X-Goveto-WAF") != "CAPTCHA-PASS" {
			t.Fatalf("cleared request failed: status=%d headers=%v", finalResp.status, finalResp.header)
		}

		// 5. Reusing clearance cookie with different User-Agent must fail binding check!
		stolenHdr := clearedHdr.Clone()
		stolenHdr.Set("User-Agent", "DifferentAgent/1.0")
		stolenResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/protected/doc?k=1", stolenHdr, nil)
		if stolenResp.status != http.StatusServiceUnavailable {
			t.Fatalf("clearance cookie with different UA unexpectedly passed: status=%d", stolenResp.status)
		}

		// 6. If stateful (Redis active), replaying the same consumed challenge token must report replayed!
		if claim.Stateful {
			replayResp := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, goodURL, clientHdr, nil)
			if replayResp.status != http.StatusServiceUnavailable || replayResp.header.Get("X-Goveto-WAF-Challenge") != "replayed" {
				t.Fatalf("stateful challenge replay should report replayed: status=%d challenge=%q", replayResp.status, replayResp.header.Get("X-Goveto-WAF-Challenge"))
			}
		}
	})

	t.Run("rate_limit_keys_header_cookie_global_and_redis_failure_modes", func(t *testing.T) {
		// Unreachable Redis URL for testing OPEN / LOCAL / CLOSED failure modes cleanly
		t.Setenv("EDGE_AGENT_REDIS_URL", "redis://127.0.0.1:1/0")
		applyWAF(policy.WAFPolicy{
			Enabled: true,
			RuleSets: []policy.WAFRuleSet{{
				ID: "rl", Name: "RateLimit", Enabled: true,
				Rules: []policy.WAFRule{
					{
						ID: "rl-header", Name: "Header RL", Enabled: true, Type: policy.WAFRuleTypeRateLimit,
						Key: "HEADER", KeyName: "X-Tenant", Requests: 1, WindowSeconds: 60, Backend: "LOCAL",
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/rl-header"}}}}},
						Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusTooManyRequests},
					},
					{
						ID: "rl-redis-open", Name: "Redis Open", Enabled: true, Type: policy.WAFRuleTypeRateLimit,
						Key: "GLOBAL", Requests: 1, WindowSeconds: 60, Backend: "REDIS", FailureMode: "OPEN",
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/redis-open"}}}}},
						Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusTooManyRequests},
					},
					{
						ID: "rl-redis-local", Name: "Redis Local", Enabled: true, Type: policy.WAFRuleTypeRateLimit,
						Key: "COOKIE", KeyName: "cid", Requests: 1, WindowSeconds: 60, Backend: "REDIS", FailureMode: "LOCAL",
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/redis-local"}}}}},
						Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusTooManyRequests},
					},
					{
						ID: "rl-redis-closed", Name: "Redis Closed", Enabled: true, Type: policy.WAFRuleTypeRateLimit,
						Key: "GLOBAL", Requests: 1, WindowSeconds: 60, Backend: "REDIS", FailureMode: "CLOSED",
						Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/redis-closed"}}}}},
						Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusTooManyRequests},
					},
				},
			}},
		}, false)

		// HEADER key isolates tenants
		if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/rl-header", http.Header{"X-Tenant": {"t1"}}, nil); r.status != 200 {
			t.Fatalf("t1 #1 status=%d", r.status)
		}
		if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/rl-header", http.Header{"X-Tenant": {"t1"}}, nil); r.status != http.StatusTooManyRequests || r.header.Get("Retry-After") == "" {
			t.Fatalf("t1 #2 expected 429 with Retry-After, got status=%d headers=%v", r.status, r.header)
		}
		if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/rl-header", http.Header{"X-Tenant": {"t2"}}, nil); r.status != 200 {
			t.Fatalf("t2 #1 should not be limited by t1, status=%d", r.status)
		}

		// Redis OPEN fails open (allows repeated requests)
		for range 3 {
			if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/redis-open", nil, nil); r.status != 200 {
				t.Fatalf("Redis OPEN should allow, got %d", r.status)
			}
		}

		// Redis LOCAL falls back to local rate limiter (1 allowed, 2nd 429)
		if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/redis-local", http.Header{"Cookie": {"cid=u1"}}, nil); r.status != 200 {
			t.Fatalf("Redis LOCAL #1 status=%d", r.status)
		}
		if r := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/redis-local", http.Header{"Cookie": {"cid=u1"}}, nil); r.status != http.StatusTooManyRequests {
			t.Fatalf("Redis LOCAL #2 expected 429, got %d", r.status)
		}

		// Redis CLOSED fails closed with 503 + X-Goveto-WAF: ERROR
		rClosed := requestEdgeRaw(t, port, "waf.example.test", http.MethodGet, "/redis-closed", nil, nil)
		if rClosed.status != http.StatusServiceUnavailable || rClosed.header.Get("X-Goveto-WAF") != "ERROR" {
			t.Fatalf("Redis CLOSED expected 503 ERROR, got status=%d headers=%v", rClosed.status, rClosed.header)
		}
	})
}

func TestBehaviorWAFDistributedRedisLive(t *testing.T) {
	redisURL := testRedisURL()
	if redisURL == "" {
		t.Skip("EDGE_AGENT_TEST_REDIS_URL / EDGE_AGENT_REDIS_URL not set; skipping live Redis WAF E2E test")
	}
	t.Setenv("EDGE_AGENT_REDIS_URL", redisURL)

	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "redis-origin-ok")
	}))
	defer origin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)
	challengeSecret := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte("R"), 32))
	uniqueRuleID := "redis-rl-" + uuid.NewString()[:8]
	uniqueCaptchaID := "redis-cap-" + uuid.NewString()[:8]

	wp := policy.WAFPolicy{
		Enabled:           true,
		TrustedProxyChain: true,
		TrustedProxies:    []string{"127.0.0.1/32"},
		RuleSets: []policy.WAFRuleSet{{
			ID: "dist", Name: "Distributed", Enabled: true,
			Rules: []policy.WAFRule{
				{
					ID: uniqueRuleID, Name: "Distributed RL", Enabled: true, Type: policy.WAFRuleTypeRateLimit,
					Key: "CLIENT_IP", Requests: 2, WindowSeconds: 30, Burst: 0, Backend: "REDIS", FailureMode: "CLOSED",
					Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/dist-rl"}}}}},
					Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusTooManyRequests},
				},
				{
					ID: uniqueCaptchaID, Name: "Stateful Captcha", Enabled: true, Type: policy.WAFRuleTypeMatch,
					Conditions: policy.WAFConditions{Operator: "AND", Groups: []policy.WAFConditionGroup{{Operator: "AND", Conditions: []policy.WAFCondition{{Field: "PATH", Operator: "EQUALS", Value: "/dist-captcha"}}}}},
					Action:     policy.WAFAction{Type: policy.WAFActionCaptcha},
				},
			},
		}},
	}
	wafMap := toMap(t, wp)
	wafMap["challenge_secret"] = challengeSecret

	site := SiteConfig{
		SiteID:   "site-waf-redis-live",
		Version:  1,
		Domains:  []string{"waf-redis.example.test"},
		Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
		Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
		WAF:      wafMap,
	}
	if err := manager.ApplySite(site); err != nil {
		t.Fatalf("apply live Redis WAF site: %v", err)
	}

	// 1. Live Redis distributed rate limit (FailureMode=CLOSED proves Redis actually answered!)
	hdr := http.Header{"X-Forwarded-For": {"198.51.100.77"}}
	for i := 1; i <= 3; i++ {
		r := requestEdgeRaw(t, port, "waf-redis.example.test", http.MethodGet, "/dist-rl", hdr, nil)
		if i <= 2 && r.status != http.StatusOK {
			t.Fatalf("distributed RL request %d status=%d want 200", i, r.status)
		}
		if i == 3 && (r.status != http.StatusTooManyRequests || r.header.Get("X-Goveto-WAF-Rule") != uniqueRuleID) {
			t.Fatalf("distributed RL request 3 status=%d headers=%v want 429", r.status, r.header)
		}
	}

	// 2. Live Redis stateful CAPTCHA: challenge must be marked Stateful=true and replay must be rejected!
	ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
	capHdr := http.Header{
		"User-Agent":      {ua},
		"Accept-Language": {"en-US,en;q=0.9"},
		"X-Forwarded-For": {"203.0.113.88"},
	}
	c1 := requestEdgeRaw(t, port, "waf-redis.example.test", http.MethodGet, "/dist-captcha", capHdr, nil)
	if c1.status != http.StatusServiceUnavailable {
		t.Fatalf("stateful captcha status=%d", c1.status)
	}
	token, claim := extractCaptchaToken(t, string(c1.body))
	if !claim.Stateful {
		t.Fatal("expected challenge claim.Stateful == true when live Redis is configured")
	}
	proof := solvePoWChallenge(t, claim, ua, nil)
	submitURL := "/dist-captcha?__goveto_challenge=" + url.QueryEscape(token) + "&__goveto_proof=" + url.QueryEscape(proof)
	pass := requestEdgeRaw(t, port, "waf-redis.example.test", http.MethodGet, submitURL, capHdr, nil)
	if pass.status != http.StatusSeeOther {
		t.Fatalf("first stateful solve status=%d headers=%v", pass.status, pass.header)
	}
	replay := requestEdgeRaw(t, port, "waf-redis.example.test", http.MethodGet, submitURL, capHdr, nil)
	if replay.status != http.StatusServiceUnavailable || replay.header.Get("X-Goveto-WAF-Challenge") != "replayed" {
		t.Fatalf("replayed stateful challenge status=%d header=%q want 503 replayed", replay.status, replay.header.Get("X-Goveto-WAF-Challenge"))
	}
}

func tailString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
