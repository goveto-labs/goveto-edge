package edgeagent

import (
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/policy"
	"goveto-edge/internal/testorigin"
)

func TestBehaviorCacheKeysDevModeRulesTTLAndCrossNamespacePurge(t *testing.T) {
	var hits atomic.Int32
	origin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		switch r.URL.Path {
		case "/vary-star":
			w.Header().Set("Vary", "*")
		case "/tagged/item.js":
			w.Header().Set("Surrogate-Key", "bundle-v1")
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "hit-%d:%s:%s", n, r.URL.RequestURI(), r.Header.Get("X-Tier"))
	}))
	defer origin.Close()

	canaryOrigin := testorigin.NewServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Surrogate-Key", "bundle-v1")
		_, _ = fmt.Fprintf(w, "canary-%d:%s", n, r.URL.RequestURI())
	}))
	defer canaryOrigin.Close()

	port := freePort(t)
	manager, _ := newBehaviorManager(t, port)
	manager.nodeConfig.DebugMode = true
	var version uint64

	applySite := func(cp policy.CachePolicy, dp *policy.DeliveryPolicy) {
		t.Helper()
		version++
		site := SiteConfig{
			SiteID:   "site-cache-adv",
			Version:  version,
			Domains:  []string{"cache-adv.example.test"},
			Listener: ListenerConfig{HTTPEnabled: true, HTTPPort: port},
			Origins:  []OriginConfig{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}},
			Cache:    toMap(t, cp),
		}
		if dp != nil {
			site.Delivery = toMap(t, *dp)
		}
		if err := manager.ApplySite(site); err != nil {
			t.Fatalf("apply cache site v%d: %v", version, err)
		}
	}

	t.Run("query_normalize_exclude_cookie_header_hash_hide_and_multi_rule_ttl", func(t *testing.T) {
		normTrue := true
		cp := policy.DefaultCachePolicy()
		cp.CacheKey = policy.CacheKey{
			Parts:   []string{policy.CacheKeyPartMethod, policy.CacheKeyPartHost, policy.CacheKeyPartPath, policy.CacheKeyPartQuery},
			Headers: []string{"X-Tier"},
			Cookies: []string{"locale"},
			Query:   policy.QueryKey{Normalize: &normTrue, Exclude: []string{"utm_*", "fbclid"}},
			Hash:    true,
			Hide:    true,
		}
		cp.Rules = []policy.CacheRule{
			{
				Name: "PrefixAssets",
				TTL:  policy.CacheTTL{DefaultSeconds: 600, OverrideClientTTL: true, ClientSeconds: 60},
				Conditions: policy.CacheConditions{
					GroupOperator: "AND",
					Groups: []policy.CacheConditionGroup{
						{Operator: "AND", Rules: []policy.CacheConditionRule{
							{Type: "PATH_PREFIX", Values: []string{"/static/"}},
							{Type: "EXTENSION", Values: []string{"js", "css"}},
						}},
					},
				},
			},
			{
				Name: "RegexAPI",
				TTL:  policy.CacheTTL{DefaultSeconds: 120, OverrideClientTTL: false},
				Conditions: policy.CacheConditions{
					GroupOperator: "OR",
					Groups: []policy.CacheConditionGroup{
						{Operator: "OR", Rules: []policy.CacheConditionRule{
							{Type: "PATH_REGEX", Value: `^/catalog/[0-9]+$`},
						}},
					},
				},
			},
			{
				Name: "CatchAll",
				TTL:  policy.CacheTTL{DefaultSeconds: 30},
				Conditions: policy.CacheConditions{
					GroupOperator: "OR",
					Groups: []policy.CacheConditionGroup{
						{Operator: "OR", Rules: []policy.CacheConditionRule{{Type: "ALL"}}},
					},
				},
			},
		}
		applySite(cp, nil)

		// 1. Multi-rule match + OverrideClientTTL: s-maxage=600, max-age=60
		r1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?b=2&a=1&utm_source=ads&fbclid=xyz", http.Header{
			"X-Tier": {"pro"},
			"Cookie": {"locale=en"},
		}, nil)
		if r1.status != 200 || r1.header.Get("X-Cache") != "MISS" {
			t.Fatalf("r1 status=%d x-cache=%q", r1.status, r1.header.Get("X-Cache"))
		}
		cc := r1.header.Get("Cache-Control")
		if !strings.Contains(cc, "s-maxage=600") || !strings.Contains(cc, "max-age=60") {
			t.Fatalf("expected s-maxage=600 and overridden max-age=60, got %q", cc)
		}
		// DebugMode + HideKey: Cache-Status present but must NOT expose raw key.
		cs := r1.header.Get("Cache-Status")
		if cs == "" || strings.Contains(cs, "/static/app.js") {
			t.Fatalf("expected Cache-Status without exposed raw key, got %q", cs)
		}

		// 2. Reordered query + different excluded utm_* params -> MUST HIT same entry!
		r2 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?a=1&b=2&utm_campaign=spring", http.Header{
			"X-Tier": {"pro"},
			"Cookie": {"locale=en"},
		}, nil)
		if r2.header.Get("X-Cache") != "HIT" || string(r2.body) != string(r1.body) {
			t.Fatalf("normalized/excluded query missed cache: cache=%q body=%q want %q", r2.header.Get("X-Cache"), r2.body, r1.body)
		}

		// 3. Different Cookie (`locale=ja`) -> MUST MISS (separate variant)
		rCookie := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?a=1&b=2", http.Header{
			"X-Tier": {"pro"},
			"Cookie": {"locale=ja"},
		}, nil)
		if rCookie.header.Get("X-Cache") != "MISS" || string(rCookie.body) == string(r1.body) {
			t.Fatalf("different cookie unexpectedly hit cache: cache=%q body=%q", rCookie.header.Get("X-Cache"), rCookie.body)
		}

		// 4. Different Key Header (`X-Tier: free`) -> MUST MISS
		rHeader := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?a=1&b=2", http.Header{
			"X-Tier": {"free"},
			"Cookie": {"locale=en"},
		}, nil)
		if rHeader.header.Get("X-Cache") != "MISS" {
			t.Fatalf("different X-Tier header unexpectedly hit cache: %q", rHeader.header.Get("X-Cache"))
		}

		// 5. Regex rule matches /catalog/123 with TTL 120
		rRegex := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/catalog/123", nil, nil)
		if !strings.Contains(rRegex.header.Get("Cache-Control"), "s-maxage=120") {
			t.Fatalf("regex rule TTL mismatch: %q", rRegex.header.Get("Cache-Control"))
		}

		// 6. Authorization request header bypasses cache completely
		rAuth1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?a=1&b=2", http.Header{
			"Authorization": {"Bearer token"},
			"X-Tier":        {"pro"},
			"Cookie":        {"locale=en"},
		}, nil)
		rAuth2 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/static/app.js?a=1&b=2", http.Header{
			"Authorization": {"Bearer token"},
			"X-Tier":        {"pro"},
			"Cookie":        {"locale=en"},
		}, nil)
		if rAuth1.header.Get("X-Cache") != "" || string(rAuth1.body) == string(rAuth2.body) {
			t.Fatalf("Authorization request was cached: x-cache=%q b1=%q b2=%q", rAuth1.header.Get("X-Cache"), rAuth1.body, rAuth2.body)
		}

		// 7. Vary: * response is never cached (BYPASS)
		rVary1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/vary-star", nil, nil)
		rVary2 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/vary-star", nil, nil)
		if rVary1.header.Get("X-Cache") != "BYPASS" || string(rVary1.body) == string(rVary2.body) {
			t.Fatalf("Vary: * was cached: x-cache=%q b1=%q b2=%q", rVary1.header.Get("X-Cache"), rVary1.body, rVary2.body)
		}
	})

	t.Run("query_include_whitelist_and_dev_mode_bypass", func(t *testing.T) {
		normTrue := true
		cp := cachePolicyWithCatchAllRule()
		cp.CacheKey.Query = policy.QueryKey{Normalize: &normTrue, Include: []string{"id"}}
		applySite(cp, nil)

		a := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/item?id=7&noise=1", nil, nil)
		b := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/item?id=7&noise=999", nil, nil)
		c := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/item?id=8&noise=1", nil, nil)
		if a.header.Get("X-Cache") != "MISS" || b.header.Get("X-Cache") != "HIT" || c.header.Get("X-Cache") != "MISS" {
			t.Fatalf("Query.Include failed: a=%q b=%q c=%q", a.header.Get("X-Cache"), b.header.Get("X-Cache"), c.header.Get("X-Cache"))
		}

		// Enable DevMode -> cache handlers removed, all requests go straight to origin
		cp.DevMode = true
		applySite(cp, nil)
		d1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/item?id=7", nil, nil)
		d2 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/item?id=7", nil, nil)
		if d1.header.Get("X-Cache") != "" || string(d1.body) == string(d2.body) {
			t.Fatalf("DevMode did not bypass cache: x-cache=%q d1=%q d2=%q", d1.header.Get("X-Cache"), d1.body, d2.body)
		}
	})

	t.Run("cross_namespace_purge_url_prefix_tag_all", func(t *testing.T) {
		cp := cachePolicyWithCatchAllRule()
		dp := policy.DefaultDeliveryPolicy()
		dp.OriginPools = []policy.PathOriginPool{
			{Name: "base", Paths: []string{"/tagged/*"}, Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: strings.TrimPrefix(origin.URL, "http://")}}},
			{Name: "canary", Paths: []string{"/tagged/*"}, Origins: []policy.DeliveryOrigin{{Protocol: "http", Address: strings.TrimPrefix(canaryOrigin.URL, "http://")}}},
		}
		dp.Splits = []policy.TrafficSplitRule{
			{Name: "canary", Pool: "canary", HeaderName: "X-Canary", Value: "1"},
		}
		applySite(cp, &dp)

		// Prime both pool:base and split:canary for /tagged/item.js
		base1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", nil, nil)
		canary1 := requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", http.Header{"X-Canary": {"1"}}, nil)
		if base1.header.Get("X-Cache") != "MISS" || canary1.header.Get("X-Cache") != "MISS" {
			t.Fatalf("prime failed: base=%q canary=%q", base1.header.Get("X-Cache"), canary1.header.Get("X-Cache"))
		}
		// Confirm both HIT
		if requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", nil, nil).header.Get("X-Cache") != "HIT" ||
			requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", http.Header{"X-Canary": {"1"}}, nil).header.Get("X-Cache") != "HIT" {
			t.Fatal("expected HIT on both namespaces before purge")
		}

		// URL purge must clear BOTH pool:base and split:canary variants of that URL!
		res, err := manager.PurgeDetailed(edgeprotocol.PurgeRequest{
			SiteID: "site-cache-adv",
			Type:   "URL",
			Values: []string{"https://cache-adv.example.test/tagged/item.js"},
		})
		if err != nil || res.Objects < 2 {
			t.Fatalf("cross-namespace URL purge: res=%+v err=%v", res, err)
		}
		if requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", nil, nil).header.Get("X-Cache") != "MISS" ||
			requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", http.Header{"X-Canary": {"1"}}, nil).header.Get("X-Cache") != "MISS" {
			t.Fatal("cross-namespace URL purge did not clear both namespaces")
		}

		// PREFIX purge
		if _, err := manager.PurgeDetailed(edgeprotocol.PurgeRequest{
			SiteID: "site-cache-adv",
			Type:   "PREFIX",
			Values: []string{"https://cache-adv.example.test/tagged/"},
		}); err != nil {
			t.Fatalf("PREFIX purge err: %v", err)
		}
		if requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", nil, nil).header.Get("X-Cache") != "MISS" {
			t.Fatal("PREFIX purge did not clear /tagged/item.js")
		}

		// ALL purge
		if _, err := manager.PurgeDetailed(edgeprotocol.PurgeRequest{
			SiteID: "site-cache-adv",
			Type:   "ALL",
		}); err != nil {
			t.Fatalf("ALL purge err: %v", err)
		}
		if requestEdgeRaw(t, port, "cache-adv.example.test", http.MethodGet, "/tagged/item.js", nil, nil).header.Get("X-Cache") != "MISS" {
			t.Fatal("ALL purge did not clear /tagged/item.js")
		}
	})
}
