package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ClusterCachePolicy stores cluster-wide cache behavior defaults and global
// ordered cache rules inherited by every site in a cluster.
type ClusterCachePolicy struct {
	ResponseHeaders    CacheHeaders `json:"response_headers"`
	MaxBodyBytes       uint64       `json:"max_body_bytes"`
	Methods            []string     `json:"methods"`
	BypassCacheControl []string     `json:"bypass_cache_control"`
	SurrogateKeyHeader string       `json:"surrogate_key_header,omitempty"`
	Rules              []CacheRule  `json:"rules"`
}

// DefaultClusterCachePolicy returns cluster-wide cache behavior defaults and empty global rules.
func DefaultClusterCachePolicy() ClusterCachePolicy {
	return ClusterCachePolicy{
		ResponseHeaders:    CacheHeaders{XCache: true, Age: true},
		MaxBodyBytes:       64 << 20,
		Methods:            []string{http.MethodGet, http.MethodHead},
		BypassCacheControl: []string{"no-store", "private"},
		SurrogateKeyHeader: "Surrogate-Key",
		Rules:              []CacheRule{},
	}
}

// NormalizeAndValidate normalizes and validates cluster cache behavior and rules.
func (p *ClusterCachePolicy) NormalizeAndValidate() error {
	if p.MaxBodyBytes == 0 {
		p.MaxBodyBytes = 64 << 20
	}
	if p.MaxBodyBytes > 4<<30 {
		return errors.New("max_body_bytes must be between 1 and 4294967296")
	}
	if len(p.Methods) == 0 {
		p.Methods = []string{http.MethodGet, http.MethodHead}
	}
	if err := normalizeAndValidateCacheMethods(&p.Methods, "methods"); err != nil {
		return err
	}
	if p.BypassCacheControl == nil {
		p.BypassCacheControl = []string{"no-store", "private"}
	}
	if err := normalizeAndValidateBypassDirectives(&p.BypassCacheControl, "bypass_cache_control"); err != nil {
		return err
	}
	p.SurrogateKeyHeader = http.CanonicalHeaderKey(strings.TrimSpace(p.SurrogateKeyHeader))
	if p.SurrogateKeyHeader == "" {
		p.SurrogateKeyHeader = "Surrogate-Key"
	}
	if p.SurrogateKeyHeader != "Surrogate-Key" {
		return errors.New("surrogate_key_header must be Surrogate-Key")
	}
	return NormalizeAndValidateCacheRules(&p.Rules, 32)
}

// DefaultClusterPolicyJSON encodes default cluster cache and WAF policies as JSON.
func DefaultClusterPolicyJSON() (cacheJSON, wafJSON []byte, err error) {
	cacheJSON, err = json.Marshal(DefaultClusterCachePolicy())
	if err != nil {
		return nil, nil, err
	}
	wafJSON, err = json.Marshal(DefaultClusterWAFPolicy())
	if err != nil {
		return nil, nil, err
	}
	return cacheJSON, wafJSON, nil
}

// MergeWAFPolicies combines cluster global WAF rules with site-level overrides.
// Site rule sets run first so site exceptions (e.g. ALLOW) take effect before
// cluster baseline rules. When siteCustomized is false (e.g. a site without a
// stored policy record), cluster proxy/body defaults are inherited directly.
func MergeWAFPolicies(cluster WAFPolicy, site WAFPolicy, siteCustomized bool) (WAFPolicy, error) {
	if err := cluster.NormalizeAndValidatePublic(); err != nil {
		return WAFPolicy{}, fmt.Errorf("cluster WAF policy: %w", err)
	}
	if err := site.NormalizeAndValidatePublic(); err != nil {
		return WAFPolicy{}, fmt.Errorf("site WAF policy: %w", err)
	}

	if !siteCustomized {
		merged := WAFPolicy{
			Enabled:               cluster.Enabled,
			TrustedProxyChain:     cluster.TrustedProxyChain,
			TrustedProxies:        append([]string(nil), cluster.TrustedProxies...),
			BodyInspectLimitBytes: cluster.BodyInspectLimitBytes,
			BodyOverLimitAction:   cluster.BodyOverLimitAction,
			RuleSets:              []WAFRuleSet{},
		}
		if cluster.Enabled {
			merged.RuleSets = cloneWAFRuleSets(cluster.RuleSets)
		}
		if err := merged.NormalizeAndValidate(); err != nil {
			return WAFPolicy{}, err
		}
		return merged, nil
	}

	merged := WAFPolicy{
		Enabled:               site.Enabled && (cluster.Enabled || len(site.RuleSets) > 0),
		TrustedProxyChain:     site.TrustedProxyChain,
		TrustedProxies:        append([]string(nil), site.TrustedProxies...),
		BodyInspectLimitBytes: site.BodyInspectLimitBytes,
		BodyOverLimitAction:   site.BodyOverLimitAction,
	}
	if !site.TrustedProxyChain && len(site.TrustedProxies) == 0 && len(cluster.TrustedProxies) > 0 {
		merged.TrustedProxyChain = cluster.TrustedProxyChain
		merged.TrustedProxies = append([]string(nil), cluster.TrustedProxies...)
	}

	siteSets := cloneWAFRuleSets(site.RuleSets)
	if !site.Enabled || !cluster.Enabled || len(cluster.RuleSets) == 0 {
		merged.RuleSets = siteSets
		if err := merged.NormalizeAndValidate(); err != nil {
			return WAFPolicy{}, err
		}
		return merged, nil
	}

	clusterSets := cloneWAFRuleSets(cluster.RuleSets)
	// Reserve cluster IDs first so built-in rule IDs (like builtin-xss-query) stay
	// intact if a legacy or imported site policy also carries colliding IDs.
	usedIDs := map[string]struct{}{}
	collectWAFRuleSetIDs(clusterSets, usedIDs)
	dedupeWAFRuleSetIDs(siteSets, usedIDs)

	merged.RuleSets = make([]WAFRuleSet, 0, len(siteSets)+len(clusterSets))
	merged.RuleSets = append(merged.RuleSets, siteSets...)
	merged.RuleSets = append(merged.RuleSets, clusterSets...)
	if err := merged.NormalizeAndValidate(); err != nil {
		return WAFPolicy{}, err
	}
	return merged, nil
}

// MergeCachePolicies applies cluster-wide cache behavior (response headers,
// max body bytes, default methods, default bypass directives) and appends cluster
// global cache rules after site-specific rules. A site catch-all ALL rule wins
// over a cluster ALL rule because NormalizeAndValidate requires at most one ALL
// rule at the end.
func MergeCachePolicies(cluster ClusterCachePolicy, site CachePolicy) (CachePolicy, error) {
	if err := cluster.NormalizeAndValidate(); err != nil {
		return CachePolicy{}, fmt.Errorf("cluster cache policy: %w", err)
	}
	if err := site.NormalizeAndValidatePublic(); err != nil {
		return CachePolicy{}, fmt.Errorf("site cache policy: %w", err)
	}

	site.ResponseHeaders = cluster.ResponseHeaders
	site.MaxBodyBytes = cluster.MaxBodyBytes
	site.SurrogateKeyHeader = cluster.SurrogateKeyHeader
	site.Methods = append([]string(nil), cluster.Methods...)
	site.BypassCacheControl = append([]string(nil), cluster.BypassCacheControl...)

	if len(cluster.Rules) == 0 {
		if err := site.NormalizeAndValidate(); err != nil {
			return CachePolicy{}, err
		}
		return site, nil
	}

	siteSpecific, siteAll := splitCacheAllRule(site.Rules)
	clusterSpecific, clusterAll := splitCacheAllRule(cluster.Rules)

	usedNames := map[string]struct{}{}
	merged := make([]CacheRule, 0, len(siteSpecific)+len(clusterSpecific)+1)
	for _, rule := range siteSpecific {
		cloned := cloneCacheRule(rule)
		usedNames[strings.ToLower(cloned.Name)] = struct{}{}
		merged = append(merged, cloned)
	}
	for _, rule := range clusterSpecific {
		cloned := cloneCacheRule(rule)
		cloned.Name = uniqueCacheRuleName(cloned.Name, usedNames)
		merged = append(merged, cloned)
	}

	if siteAll != nil {
		cloned := cloneCacheRule(*siteAll)
		cloned.Name = uniqueCacheRuleName(cloned.Name, usedNames)
		merged = append(merged, cloned)
	} else if clusterAll != nil {
		cloned := cloneCacheRule(*clusterAll)
		cloned.Name = uniqueCacheRuleName(cloned.Name, usedNames)
		merged = append(merged, cloned)
	}

	site.Rules = merged
	if err := site.NormalizeAndValidate(); err != nil {
		return CachePolicy{}, err
	}
	return site, nil
}

func cloneWAFRuleSets(sets []WAFRuleSet) []WAFRuleSet {
	out := make([]WAFRuleSet, len(sets))
	for i, set := range sets {
		out[i] = set
		out[i].Rules = make([]WAFRule, len(set.Rules))
		for j, rule := range set.Rules {
			out[i].Rules[j] = rule
			out[i].Rules[j].Conditions = cloneWAFConditions(rule.Conditions)
		}
	}
	return out
}

func cloneWAFConditions(conditions WAFConditions) WAFConditions {
	out := WAFConditions{
		Operator: conditions.Operator,
		Groups:   make([]WAFConditionGroup, len(conditions.Groups)),
	}
	for i, group := range conditions.Groups {
		out.Groups[i] = WAFConditionGroup{
			ID:         group.ID,
			Operator:   group.Operator,
			Conditions: make([]WAFCondition, len(group.Conditions)),
		}
		for j, condition := range group.Conditions {
			out.Groups[i].Conditions[j] = condition
			if condition.Values != nil {
				out.Groups[i].Conditions[j].Values = append([]string(nil), condition.Values...)
			}
		}
	}
	return out
}

func collectWAFRuleSetIDs(sets []WAFRuleSet, used map[string]struct{}) {
	for _, set := range sets {
		used[set.ID] = struct{}{}
		for _, rule := range set.Rules {
			used[rule.ID] = struct{}{}
			for _, group := range rule.Conditions.Groups {
				used[group.ID] = struct{}{}
				for _, condition := range group.Conditions {
					used[condition.ID] = struct{}{}
				}
			}
		}
	}
}

func dedupeWAFRuleSetIDs(sets []WAFRuleSet, used map[string]struct{}) {
	for si := range sets {
		sets[si].ID = allocateUniqueWAFID(sets[si].ID, used)
		for ri := range sets[si].Rules {
			sets[si].Rules[ri].ID = allocateUniqueWAFID(sets[si].Rules[ri].ID, used)
			for gi := range sets[si].Rules[ri].Conditions.Groups {
				sets[si].Rules[ri].Conditions.Groups[gi].ID = allocateUniqueWAFID(sets[si].Rules[ri].Conditions.Groups[gi].ID, used)
				for ci := range sets[si].Rules[ri].Conditions.Groups[gi].Conditions {
					sets[si].Rules[ri].Conditions.Groups[gi].Conditions[ci].ID = allocateUniqueWAFID(sets[si].Rules[ri].Conditions.Groups[gi].Conditions[ci].ID, used)
				}
			}
		}
	}
}

func allocateUniqueWAFID(id string, used map[string]struct{}) string {
	candidate := id
	if _, exists := used[candidate]; !exists {
		used[candidate] = struct{}{}
		return candidate
	}
	for suffix := 1; ; suffix++ {
		tag := "-site"
		if suffix > 1 {
			tag = fmt.Sprintf("-site-%d", suffix)
		}
		base := id
		if len(base)+len(tag) > 128 {
			base = base[:128-len(tag)]
		}
		candidate = base + tag
		if _, exists := used[candidate]; !exists {
			used[candidate] = struct{}{}
			return candidate
		}
	}
}

func splitCacheAllRule(rules []CacheRule) ([]CacheRule, *CacheRule) {
	if len(rules) == 0 {
		return nil, nil
	}
	last := rules[len(rules)-1]
	if cacheRuleHasAll(last) {
		return rules[:len(rules)-1], &last
	}
	return rules, nil
}

func cacheRuleHasAll(rule CacheRule) bool {
	for _, group := range rule.Conditions.Groups {
		for _, condition := range group.Rules {
			if strings.EqualFold(strings.TrimSpace(condition.Type), "ALL") {
				return true
			}
		}
	}
	return false
}

func cloneCacheRule(rule CacheRule) CacheRule {
	out := rule
	if rule.TTL.Status != nil {
		out.TTL.Status = make(map[string]int, len(rule.TTL.Status))
		for k, v := range rule.TTL.Status {
			out.TTL.Status[k] = v
		}
	}
	if rule.CacheKey != nil {
		keyCopy := *rule.CacheKey
		keyCopy.Parts = append([]string(nil), rule.CacheKey.Parts...)
		keyCopy.Headers = append([]string(nil), rule.CacheKey.Headers...)
		keyCopy.Cookies = append([]string(nil), rule.CacheKey.Cookies...)
		if rule.CacheKey.Query.Normalize != nil {
			keyCopy.Query.Normalize = boolPtr(*rule.CacheKey.Query.Normalize)
		}
		if rule.CacheKey.Query.Include != nil {
			keyCopy.Query.Include = append([]string(nil), rule.CacheKey.Query.Include...)
		}
		if rule.CacheKey.Query.Exclude != nil {
			keyCopy.Query.Exclude = append([]string(nil), rule.CacheKey.Query.Exclude...)
		}
		out.CacheKey = &keyCopy
	}
	if rule.Methods != nil {
		out.Methods = append([]string(nil), rule.Methods...)
	}
	if rule.BypassCacheControl != nil {
		copied := append([]string(nil), *rule.BypassCacheControl...)
		out.BypassCacheControl = &copied
	}
	if rule.RequestCoalescing != nil {
		out.RequestCoalescing = boolPtr(*rule.RequestCoalescing)
	}
	if rule.CacheRangeRequests != nil {
		out.CacheRangeRequests = boolPtr(*rule.CacheRangeRequests)
	}
	if rule.Stale != nil {
		staleCopy := *rule.Stale
		out.Stale = &staleCopy
	}
	out.Conditions.Groups = make([]CacheConditionGroup, len(rule.Conditions.Groups))
	for gi, group := range rule.Conditions.Groups {
		out.Conditions.Groups[gi] = CacheConditionGroup{
			Operator: group.Operator,
			Rules:    make([]CacheConditionRule, len(group.Rules)),
		}
		for ri, cond := range group.Rules {
			out.Conditions.Groups[gi].Rules[ri] = cond
			if cond.Values != nil {
				out.Conditions.Groups[gi].Rules[ri].Values = append([]string(nil), cond.Values...)
			}
		}
	}
	return out
}

func uniqueCacheRuleName(name string, used map[string]struct{}) string {
	key := strings.ToLower(name)
	if _, exists := used[key]; !exists {
		used[key] = struct{}{}
		return name
	}
	for i := 1; ; i++ {
		suffix := " (cluster)"
		if i > 1 {
			suffix = fmt.Sprintf(" (cluster %d)", i)
		}
		base := name
		if len(base)+len(suffix) > 80 {
			base = strings.TrimSpace(base[:80-len(suffix)])
		}
		candidate := base + suffix
		candidateKey := strings.ToLower(candidate)
		if _, exists := used[candidateKey]; !exists {
			used[candidateKey] = struct{}{}
			return candidate
		}
	}
}
