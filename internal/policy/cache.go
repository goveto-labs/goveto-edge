package policy

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

type CachePolicy struct {
	ResponseHeaders    CacheHeaders `json:"response_headers"`
	DevMode            bool         `json:"dev_mode,omitempty"`
	RequestCoalescing  bool         `json:"request_coalescing"`
	CacheRangeRequests bool         `json:"cache_range_requests"`
	MaxBodyBytes       uint64       `json:"max_body_bytes"`
	Stale              CacheStale   `json:"stale"`
	Rules              []CacheRule  `json:"rules"`
	Methods            []string     `json:"methods"`
	CacheKey           CacheKey     `json:"cache_key"`
	BypassCacheControl []string     `json:"bypass_cache_control"`
	SurrogateKeyHeader string       `json:"surrogate_key_header"`
}

type CacheHeaders struct {
	XCache bool `json:"x_cache"`
	Age    bool `json:"age"`
}
type CacheStale struct {
	Enabled                bool `json:"enabled"`
	IfErrorSeconds         int  `json:"if_error_seconds"`
	WhileRevalidateSeconds int  `json:"while_revalidate_seconds"`
}
type CacheTTL struct {
	DefaultSeconds    int            `json:"default_seconds"`
	Status            map[string]int `json:"status"`
	OverrideClientTTL bool           `json:"override_client_ttl"`
	ClientSeconds     int            `json:"client_seconds"`
}
type CacheRule struct {
	Name               string          `json:"name"`
	TTL                CacheTTL        `json:"ttl"`
	Conditions         CacheConditions `json:"conditions"`
	CacheKey           *CacheKey       `json:"cache_key,omitempty"`
	Methods            []string        `json:"methods,omitempty"`
	BypassCacheControl *[]string       `json:"bypass_cache_control,omitempty"`
	RequestCoalescing  *bool           `json:"request_coalescing,omitempty"`
	CacheRangeRequests *bool           `json:"cache_range_requests,omitempty"`
	Stale              *CacheStale     `json:"stale,omitempty"`
}

const (
	CacheKeyPartMethod = "METHOD"
	CacheKeyPartScheme = "SCHEME"
	CacheKeyPartHost   = "HOST"
	CacheKeyPartPath   = "PATH"
	CacheKeyPartQuery  = "QUERY"
)

type CacheKey struct {
	Parts   []string `json:"parts"`
	Headers []string `json:"headers"`
	Query   QueryKey `json:"query"`
	Cookies []string `json:"cookies"`
}

// QueryKey controls how the query component of a cache key is canonicalized.
// Disordered query strings (e.g. ?b=2&a=1) and tracking parameters
// (utm_*) otherwise fragment the cache and destroy hit rates.
type QueryKey struct {
	// Normalize sorts query parameters by name so that ?b=2&a=1 and
	// ?a=1&b=2 collapse to a single cache entry.
	//
	// nil/omitted means enabled (site-wide default). Only an explicit
	// false disables sorting. NormalizeAndValidate materializes the
	// default so saved policies persist the effective value.
	Normalize *bool `json:"normalize,omitempty"`
	// Include whitelists the query parameters that participate in the key;
	// every other parameter is dropped. Mutually exclusive with Exclude.
	Include []string `json:"include,omitempty"`
	// Exclude blacklists query parameters that are dropped from the key.
	// A trailing "*" matches by prefix (e.g. "utm_*" drops utm_source).
	// Mutually exclusive with Include.
	Exclude []string `json:"exclude,omitempty"`
}

// NormalizeEnabled reports whether query-parameter sorting is on. Missing
// configuration defaults to enabled.
func (q QueryKey) NormalizeEnabled() bool {
	return q.Normalize == nil || *q.Normalize
}

type CacheConditions struct {
	GroupOperator string                `json:"group_operator"`
	Groups        []CacheConditionGroup `json:"groups"`
}
type CacheConditionGroup struct {
	Operator string               `json:"operator"`
	Rules    []CacheConditionRule `json:"rules"`
}
type CacheConditionRule struct {
	Type   string   `json:"type"`
	Value  string   `json:"value,omitempty"`
	Values []string `json:"values,omitempty"`
}

// DefaultCacheKey returns the default key template used when a rule does not override it.
func DefaultCacheKey() CacheKey {
	return CacheKey{
		Parts: []string{
			CacheKeyPartMethod,
			CacheKeyPartHost,
			CacheKeyPartPath,
			CacheKeyPartQuery,
		},
		Headers: []string{},
		Query:   QueryKey{Normalize: boolPtr(true)},
		Cookies: []string{},
	}
}

func DefaultCachePolicy() CachePolicy {
	return CachePolicy{
		ResponseHeaders:    CacheHeaders{XCache: true, Age: true},
		RequestCoalescing:  true,
		CacheRangeRequests: true,
		MaxBodyBytes:       64 << 20,
		Stale: CacheStale{
			Enabled: true, IfErrorSeconds: 86400, WhileRevalidateSeconds: 30,
		},
		Rules:              []CacheRule{},
		Methods:            []string{http.MethodGet, http.MethodHead},
		CacheKey:           DefaultCacheKey(),
		BypassCacheControl: []string{"no-store", "private"},
		SurrogateKeyHeader: "Surrogate-Key",
	}
}

func (p *CachePolicy) NormalizeAndValidate() error {
	return p.normalizeAndValidate(64)
}

func (p *CachePolicy) NormalizeAndValidatePublic() error {
	return p.normalizeAndValidate(32)
}

func (p *CachePolicy) normalizeAndValidate(maxRules int) error {
	if err := normalizeAndValidateCacheStale(&p.Stale, "stale"); err != nil {
		return err
	}
	if p.MaxBodyBytes < 1 || p.MaxBodyBytes > 4<<30 {
		return errors.New("max_body_bytes must be between 1 and 4294967296")
	}

	if err := normalizeAndValidateCacheMethods(&p.Methods, "methods"); err != nil {
		return err
	}
	if !methodsAllowCoalescing(p.Methods) {
		p.RequestCoalescing = false
	}

	if err := normalizeAndValidateCacheKey(&p.CacheKey, "cache_key"); err != nil {
		return err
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

	return NormalizeAndValidateCacheRules(&p.Rules, maxRules)
}

func normalizeAndValidateCacheStale(stale *CacheStale, prefix string) error {
	if stale.Enabled && (stale.IfErrorSeconds < 1 || stale.IfErrorSeconds > 31536000) {
		return fmt.Errorf("%s.if_error_seconds must be between 1 and 31536000", prefix)
	}
	if stale.Enabled && (stale.WhileRevalidateSeconds < 0 || stale.WhileRevalidateSeconds > 31536000) {
		return fmt.Errorf("%s.while_revalidate_seconds must be between 0 and 31536000", prefix)
	}
	return nil
}

func normalizeAndValidateCacheMethods(methods *[]string, prefix string) error {
	if len(*methods) == 0 || len(*methods) > 8 {
		return fmt.Errorf("%s must contain between 1 and 8 values", prefix)
	}
	allowedMethods := map[string]struct{}{
		http.MethodGet: {}, http.MethodHead: {}, http.MethodPost: {}, http.MethodPut: {},
		http.MethodPatch: {}, http.MethodDelete: {}, http.MethodOptions: {},
	}
	seenMethods := map[string]struct{}{}
	for i, method := range *methods {
		method = strings.ToUpper(strings.TrimSpace(method))
		if _, ok := allowedMethods[method]; !ok {
			return fmt.Errorf("unsupported cache method %q", method)
		}
		if _, ok := seenMethods[method]; ok {
			return fmt.Errorf("duplicate cache method %q", method)
		}
		seenMethods[method] = struct{}{}
		(*methods)[i] = method
	}
	sort.Strings(*methods)
	return nil
}

func methodsAllowCoalescing(methods []string) bool {
	for _, method := range methods {
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			return false
		}
	}
	return true
}

func normalizeAndValidateCacheKey(key *CacheKey, prefix string) error {
	allowedKeyParts := map[string]struct{}{
		CacheKeyPartMethod: {},
		CacheKeyPartScheme: {},
		CacheKeyPartHost:   {},
		CacheKeyPartPath:   {},
		CacheKeyPartQuery:  {},
	}
	keyPartOrder := map[string]int{
		CacheKeyPartMethod: 0,
		CacheKeyPartScheme: 1,
		CacheKeyPartHost:   2,
		CacheKeyPartPath:   3,
		CacheKeyPartQuery:  4,
	}
	seenKeyParts := map[string]struct{}{}
	for i, part := range key.Parts {
		part = strings.ToUpper(strings.TrimSpace(part))
		if _, ok := allowedKeyParts[part]; !ok {
			return fmt.Errorf("unsupported cache key part %q", part)
		}
		if _, ok := seenKeyParts[part]; ok {
			return fmt.Errorf("duplicate cache key part %q", part)
		}
		seenKeyParts[part] = struct{}{}
		key.Parts[i] = part
	}
	if _, ok := seenKeyParts[CacheKeyPartPath]; !ok {
		return fmt.Errorf("%s.parts must include PATH", prefix)
	}
	sort.Slice(key.Parts, func(i, j int) bool {
		return keyPartOrder[key.Parts[i]] < keyPartOrder[key.Parts[j]]
	})

	seenHeaders := map[string]struct{}{}
	normalizedHeaders := make([]string, 0, len(key.Headers))
	headerNamePattern := regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
	for _, header := range key.Headers {
		header = http.CanonicalHeaderKey(strings.TrimSpace(header))
		if !headerNamePattern.MatchString(header) {
			return fmt.Errorf("invalid cache key header %q", header)
		}
		// Content coding is negotiated by the compression layer and response Vary handling.
		if strings.EqualFold(header, "Accept-Encoding") {
			continue
		}
		if _, ok := seenHeaders[header]; ok {
			return fmt.Errorf("duplicate cache key header %q", header)
		}
		seenHeaders[header] = struct{}{}
		normalizedHeaders = append(normalizedHeaders, header)
	}
	sort.Strings(normalizedHeaders)
	key.Headers = normalizedHeaders

	if err := normalizeAndValidateQueryKey(&key.Query); err != nil {
		return err
	}
	if err := normalizeAndValidateCookieNames(&key.Cookies); err != nil {
		return err
	}
	return nil
}

func normalizeAndValidateBypassDirectives(directives *[]string, _ string) error {
	if *directives == nil {
		*directives = []string{}
		return nil
	}
	seenDirectives := map[string]struct{}{}
	directivePattern := regexp.MustCompile(`^[a-z][a-z0-9_-]*(?:=[a-z0-9._-]+)?$`)
	for i, directive := range *directives {
		directive = strings.ToLower(strings.TrimSpace(directive))
		if strings.ContainsAny(directive, " \t\r\n") {
			return fmt.Errorf("invalid bypass Cache-Control value %q", directive)
		}
		if !directivePattern.MatchString(directive) {
			return fmt.Errorf("invalid bypass Cache-Control value %q", directive)
		}
		if _, ok := seenDirectives[directive]; ok {
			return fmt.Errorf("duplicate bypass Cache-Control value %q", directive)
		}
		seenDirectives[directive] = struct{}{}
		(*directives)[i] = directive
	}
	sort.Strings(*directives)
	return nil
}

// NormalizeAndValidateCacheRules normalizes and validates an ordered slice of cache rules.
func NormalizeAndValidateCacheRules(rules *[]CacheRule, maxRules int) error {
	if *rules == nil {
		*rules = []CacheRule{}
	}
	if maxRules > 0 && len(*rules) > maxRules {
		return fmt.Errorf("rules must contain at most %d cache rules", maxRules)
	}
	seenNames := map[string]struct{}{}
	for index := range *rules {
		rule := &(*rules)[index]
		rule.Name = strings.TrimSpace(rule.Name)
		if rule.Name == "" || len(rule.Name) > 80 {
			return fmt.Errorf("rules[%d].name must contain between 1 and 80 characters", index)
		}
		key := strings.ToLower(rule.Name)
		if _, ok := seenNames[key]; ok {
			return fmt.Errorf("duplicate cache rule name %q", rule.Name)
		}
		seenNames[key] = struct{}{}
		if err := normalizeCacheTTL(&rule.TTL, fmt.Sprintf("rules[%d].ttl", index)); err != nil {
			return err
		}
		hasAll, err := normalizeCacheConditions(&rule.Conditions, fmt.Sprintf("rules[%d].conditions", index))
		if err != nil {
			return err
		}
		if hasAll && index != len(*rules)-1 {
			return fmt.Errorf("rules[%d] matches all requests and must be last", index)
		}
		if rule.CacheKey != nil {
			if err := normalizeAndValidateCacheKey(rule.CacheKey, fmt.Sprintf("rules[%d].cache_key", index)); err != nil {
				return err
			}
		}
		if len(rule.Methods) > 0 {
			if err := normalizeAndValidateCacheMethods(&rule.Methods, fmt.Sprintf("rules[%d].methods", index)); err != nil {
				return err
			}
			if rule.RequestCoalescing != nil && *rule.RequestCoalescing && !methodsAllowCoalescing(rule.Methods) {
				v := false
				rule.RequestCoalescing = &v
			}
		}
		if rule.BypassCacheControl != nil {
			if err := normalizeAndValidateBypassDirectives(rule.BypassCacheControl, fmt.Sprintf("rules[%d].bypass_cache_control", index)); err != nil {
				return err
			}
		}
		if rule.Stale != nil {
			if err := normalizeAndValidateCacheStale(rule.Stale, fmt.Sprintf("rules[%d].stale", index)); err != nil {
				return err
			}
		}
	}
	return nil
}

func normalizeCacheTTL(ttl *CacheTTL, prefix string) error {
	if ttl.DefaultSeconds < 1 || ttl.DefaultSeconds > 31536000 {
		return fmt.Errorf("%s.default_seconds must be between 1 and 31536000", prefix)
	}
	if ttl.OverrideClientTTL && (ttl.ClientSeconds < 0 || ttl.ClientSeconds > 31536000) {
		return fmt.Errorf("%s.client_seconds must be between 0 and 31536000", prefix)
	}
	for status, seconds := range ttl.Status {
		if !regexp.MustCompile(`^[1-5][0-9][0-9]$`).MatchString(status) || seconds < 1 || seconds > 31536000 {
			return fmt.Errorf("invalid %s.status TTL for %q", prefix, status)
		}
	}
	return nil
}

func normalizeCacheConditions(conditions *CacheConditions, prefix string) (bool, error) {
	conditions.GroupOperator = strings.ToUpper(strings.TrimSpace(conditions.GroupOperator))
	if conditions.GroupOperator == "" {
		conditions.GroupOperator = "OR"
	}
	if !booleanOperator(conditions.GroupOperator) {
		return false, fmt.Errorf("%s.group_operator must be AND or OR", prefix)
	}
	if len(conditions.Groups) == 0 || len(conditions.Groups) > 16 {
		return false, fmt.Errorf("%s must contain between 1 and 16 groups", prefix)
	}
	all := false
	for gi := range conditions.Groups {
		group := &conditions.Groups[gi]
		group.Operator = strings.ToUpper(strings.TrimSpace(group.Operator))
		if !booleanOperator(group.Operator) {
			return false, fmt.Errorf("%s.groups[%d].operator must be AND or OR", prefix, gi)
		}
		if len(group.Rules) == 0 || len(group.Rules) > 32 {
			return false, fmt.Errorf("%s.groups[%d] must contain between 1 and 32 rules", prefix, gi)
		}

		for ri := range group.Rules {
			rule := &group.Rules[ri]
			rule.Type = strings.ToUpper(strings.TrimSpace(rule.Type))
			switch rule.Type {
			case "ALL":
				all = true
				if len(group.Rules) != 1 || len(conditions.Groups) != 1 {
					return false, errors.New("ALL cannot be combined with other cache conditions")
				}
			case "EXTENSION":
				if len(rule.Values) == 0 {
					return false, fmt.Errorf("%s extension rule %d/%d requires values", prefix, gi, ri)
				}
				for i := range rule.Values {
					rule.Values[i] = strings.TrimPrefix(
						strings.ToLower(strings.TrimSpace(rule.Values[i])),
						".",
					)
					if !regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`).MatchString(rule.Values[i]) {
						return false, fmt.Errorf("invalid extension %q", rule.Values[i])
					}
				}
			case "PATH_PREFIX":
				if len(rule.Values) == 0 {
					return false, fmt.Errorf("%s path prefix rule %d/%d requires values", prefix, gi, ri)
				}
				for _, value := range rule.Values {
					if !strings.HasPrefix(value, "/") {
						return false, fmt.Errorf("path prefix %q must start with /", value)
					}
				}
			case "PATH_REGEX":
				rule.Value = strings.TrimSpace(rule.Value)
				if rule.Value == "" {
					return false, fmt.Errorf("%s path regex rule %d/%d requires value", prefix, gi, ri)
				}
				if _, err := regexp.Compile(rule.Value); err != nil {
					return false, fmt.Errorf("invalid path regex: %w", err)
				}
			default:
				return false, fmt.Errorf("unsupported cache condition type %q", rule.Type)
			}
		}
	}
	return all, nil
}

func booleanOperator(value string) bool { return value == "AND" || value == "OR" }

var queryParamPattern = regexp.MustCompile(`^[A-Za-z0-9_.\-]+(?:\*)?$`)

func boolPtr(value bool) *bool { return &value }

func normalizeAndValidateQueryKey(query *QueryKey) error {
	// Site-wide default: sort query params unless the operator explicitly disables it.
	if query.Normalize == nil {
		query.Normalize = boolPtr(true)
	}
	if len(query.Include) > 0 && len(query.Exclude) > 0 {
		return errors.New("cache_key.query.include and exclude are mutually exclusive")
	}
	normalize := func(values []string) ([]string, error) {
		seen := map[string]struct{}{}
		result := make([]string, 0, len(values))
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value == "" || !queryParamPattern.MatchString(value) {
				return nil, fmt.Errorf("invalid query parameter name %q", value)
			}
			lower := strings.ToLower(value)
			if _, ok := seen[lower]; ok {
				return nil, fmt.Errorf("duplicate query parameter %q", value)
			}
			seen[lower] = struct{}{}
			result = append(result, lower)
		}
		sort.Strings(result)
		return result, nil
	}
	var err error
	if query.Include, err = normalize(query.Include); err != nil {
		return fmt.Errorf("cache_key.query.include: %w", err)
	}
	if query.Exclude, err = normalize(query.Exclude); err != nil {
		return fmt.Errorf("cache_key.query.exclude: %w", err)
	}
	return nil
}

var cookieNamePattern = regexp.MustCompile(`^[A-Za-z0-9_!#$%&'*+.^` + "`" + `|~-]+$`)

func normalizeAndValidateCookieNames(cookies *[]string) error {
	seen := map[string]struct{}{}
	normalized := make([]string, 0, len(*cookies))
	for _, name := range *cookies {
		name = strings.TrimSpace(name)
		if name == "" || !cookieNamePattern.MatchString(name) {
			return fmt.Errorf("invalid cache key cookie name %q", name)
		}
		if _, ok := seen[name]; ok {
			return fmt.Errorf("duplicate cache key cookie %q", name)
		}
		seen[name] = struct{}{}
		normalized = append(normalized, name)
	}
	sort.Strings(normalized)
	*cookies = normalized
	return nil
}
