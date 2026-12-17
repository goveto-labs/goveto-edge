package policy

import (
	"testing"
)

func TestMergeWAFPoliciesInheritanceAndOverrides(t *testing.T) {
	cluster := DefaultClusterWAFPolicy()
	cluster.TrustedProxyChain = true
	cluster.TrustedProxies = []string{"10.0.0.0/8"}

	// Uncustomized site inherits cluster WAF policy directly.
	inherited, err := MergeWAFPolicies(cluster, DefaultWAFPolicy(), false)
	if err != nil {
		t.Fatal(err)
	}
	if !inherited.Enabled || !inherited.TrustedProxyChain || len(inherited.TrustedProxies) != 1 || len(inherited.RuleSets) != 5 {
		t.Fatalf("unexpected inherited policy: %#v", inherited)
	}

	// Customized site runs site rule sets before cluster rule sets, and dedupes ID collisions cleanly.
	site := WAFPolicy{
		Enabled: true,
		RuleSets: []WAFRuleSet{{
			ID:      "builtin-xss", // Intentional collision with cluster built-in ID
			Name:    "Site allow",
			Enabled: true,
			Rules: []WAFRule{{
				ID:      "builtin-xss-query",
				Name:    "Allow webhook",
				Enabled: true,
				Type:    WAFRuleTypeMatch,
				Conditions: singleWAFCondition(WAFCondition{
					ID: "site-cond", Field: "PATH", Operator: "PREFIX", Value: "/webhook",
				}),
				Action: WAFAction{Type: WAFActionAllow},
			}},
		}},
	}
	merged, err := MergeWAFPolicies(cluster, site, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.RuleSets) != 6 {
		t.Fatalf("merged rule_sets len = %d, want 6", len(merged.RuleSets))
	}
	if merged.RuleSets[0].ID != "builtin-xss-site" || merged.RuleSets[1].ID != "builtin-xss" {
		t.Fatalf("expected site override first and cluster builtin preserved: %#v", merged.RuleSets[:2])
	}
	if !merged.TrustedProxyChain || len(merged.TrustedProxies) != 1 {
		t.Fatalf("expected site without proxy overrides to inherit cluster proxies: %#v", merged)
	}

	// Site explicitly turning WAF off disables evaluation even if cluster WAF is enabled.
	siteOff := WAFPolicy{Enabled: false}
	disabledMerged, err := MergeWAFPolicies(cluster, siteOff, true)
	if err != nil {
		t.Fatal(err)
	}
	if disabledMerged.Enabled {
		t.Fatalf("expected site disabled flag to disable effective WAF: %#v", disabledMerged)
	}

	// Cluster WAF disabled skips cluster built-ins while preserving custom site rules.
	clusterOff := DefaultClusterWAFPolicy()
	clusterOff.Enabled = false
	customOnly, err := MergeWAFPolicies(clusterOff, site, true)
	if err != nil {
		t.Fatal(err)
	}
	if !customOnly.Enabled || len(customOnly.RuleSets) != 1 || customOnly.RuleSets[0].Name != "Site allow" {
		t.Fatalf("expected only custom site rules to run: %#v", customOnly)
	}

	// Cluster WAF disabled with uncustomized site results in disabled effective WAF.
	allOff, err := MergeWAFPolicies(clusterOff, DefaultWAFPolicy(), false)
	if err != nil {
		t.Fatal(err)
	}
	if allOff.Enabled || len(allOff.RuleSets) != 0 {
		t.Fatalf("expected WAF disabled when cluster off and site uncustomized: %#v", allOff)
	}
}

func TestMergeCachePoliciesPrecedenceAndAllRuleResolution(t *testing.T) {
	prefixRule := func(name, pathPrefix string, ttl int) CacheRule {
		return CacheRule{
			Name: name,
			TTL:  CacheTTL{DefaultSeconds: ttl, ClientSeconds: ttl},
			Conditions: CacheConditions{
				GroupOperator: "OR",
				Groups: []CacheConditionGroup{{
					Operator: "OR",
					Rules:    []CacheConditionRule{{Type: "PATH_PREFIX", Values: []string{pathPrefix}}},
				}},
			},
		}
	}
	allRule := func(name string, ttl int) CacheRule {
		return CacheRule{
			Name: name,
			TTL:  CacheTTL{DefaultSeconds: ttl, ClientSeconds: ttl},
			Conditions: CacheConditions{
				GroupOperator: "OR",
				Groups: []CacheConditionGroup{{
					Operator: "OR",
					Rules:    []CacheConditionRule{{Type: "ALL"}},
				}},
			},
		}
	}

	cluster := ClusterCachePolicy{
		Rules: []CacheRule{
			prefixRule("Static", "/static/", 3600),
			allRule("Global fallback", 120),
		},
	}
	site := DefaultCachePolicy()
	site.Rules = []CacheRule{
		prefixRule("Static", "/assets/", 600),
	}

	merged, err := MergeCachePolicies(cluster, site)
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Rules) != 3 {
		t.Fatalf("merged rules len = %d, want 3", len(merged.Rules))
	}
	if merged.Rules[0].Name != "Static" || merged.Rules[1].Name != "Static (cluster)" || merged.Rules[2].Name != "Global fallback" {
		t.Fatalf("unexpected merged rule order/names: %#v", []string{merged.Rules[0].Name, merged.Rules[1].Name, merged.Rules[2].Name})
	}
	if merged.Rules[2].TTL.DefaultSeconds != 120 {
		t.Fatalf("unexpected catch-all TTL: %d", merged.Rules[2].TTL.DefaultSeconds)
	}

	// Site catch-all ALL rule overrides cluster catch-all ALL rule so ALL stays last.
	site.Rules = append(site.Rules, allRule("Site fallback", 30))
	mergedOverride, err := MergeCachePolicies(cluster, site)
	if err != nil {
		t.Fatal(err)
	}
	if len(mergedOverride.Rules) != 3 || mergedOverride.Rules[2].Name != "Site fallback" {
		t.Fatalf("expected site ALL rule to replace cluster ALL rule: %#v", mergedOverride.Rules)
	}

	// Cluster big items (max_body_bytes, response_headers, default methods & bypass) always propagate even with no cluster rules.
	clusterBehavior := ClusterCachePolicy{
		ResponseHeaders:    CacheHeaders{XCache: false, Age: true},
		MaxBodyBytes:       16 << 20,
		Methods:            []string{"GET", "HEAD", "OPTIONS"},
		BypassCacheControl: []string{"no-store"},
		Rules:              []CacheRule{},
	}
	mergedBehavior, err := MergeCachePolicies(clusterBehavior, site)
	if err != nil {
		t.Fatal(err)
	}
	if mergedBehavior.ResponseHeaders.XCache || !mergedBehavior.ResponseHeaders.Age || mergedBehavior.MaxBodyBytes != 16<<20 {
		t.Fatalf("expected cluster behavior settings to propagate: %#v", mergedBehavior)
	}
	if len(mergedBehavior.Methods) != 3 || len(mergedBehavior.BypassCacheControl) != 1 || mergedBehavior.BypassCacheControl[0] != "no-store" {
		t.Fatalf("expected cluster methods/bypass defaults to propagate: %#v", mergedBehavior)
	}
}
