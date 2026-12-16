package cachematch

import (
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"goveto-edge/internal/cacherange"
	"goveto-edge/internal/policy"
)

type bypassDirective struct {
	full      string
	hasEquals bool
}

type compiledRule struct {
	ruleType string
	values   []string
	extSet   map[string]struct{}
	regex    *regexp.Regexp
}

type compiledGroup struct {
	isAnd bool
	rules []compiledRule
}

type Matcher struct {
	Conditions         policy.CacheConditions `json:"conditions"`
	CacheRangeRequests bool                   `json:"cache_range_requests"`
	BypassCacheControl []string               `json:"bypass_cache_control,omitempty"`
	compiled           [][]*regexp.Regexp
	compiledGroups     []compiledGroup
	groupIsAnd         bool
	compiledBypass     []bypassDirective
	provisioned        bool
}

func init() { caddy.RegisterModule(Matcher{}) }

func (Matcher) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.matchers.goveto_cache", New: func() caddy.Module { return new(Matcher) }}
}

func (m *Matcher) Provision(_ caddy.Context) error {
	m.compiled = make([][]*regexp.Regexp, len(m.Conditions.Groups))
	m.compiledGroups = make([]compiledGroup, len(m.Conditions.Groups))
	m.groupIsAnd = m.Conditions.GroupOperator == "AND"
	for gi, group := range m.Conditions.Groups {
		m.compiled[gi] = make([]*regexp.Regexp, len(group.Rules))
		cg := compiledGroup{
			isAnd: group.Operator == "AND",
			rules: make([]compiledRule, len(group.Rules)),
		}
		for ri, rule := range group.Rules {
			cr := compiledRule{ruleType: rule.Type, values: rule.Values}
			if rule.Type == "PATH_REGEX" {
				compiled, err := regexp.Compile(rule.Value)
				if err != nil {
					return err
				}
				m.compiled[gi][ri] = compiled
				cr.regex = compiled
			} else if rule.Type == "EXTENSION" && len(rule.Values) > 4 {
				set := make(map[string]struct{}, len(rule.Values))
				for _, v := range rule.Values {
					set[v] = struct{}{}
				}
				cr.extSet = set
			}
			cg.rules[ri] = cr
		}
		m.compiledGroups[gi] = cg
	}
	if len(m.BypassCacheControl) > 0 {
		m.compiledBypass = make([]bypassDirective, len(m.BypassCacheControl))
		for i, candidate := range m.BypassCacheControl {
			norm := normalizeDirective(candidate)
			m.compiledBypass[i] = bypassDirective{full: norm, hasEquals: strings.Contains(norm, "=")}
		}
	}
	m.provisioned = true
	return nil
}

func (m Matcher) Match(r *http.Request) bool {
	if len(m.BypassCacheControl) > 0 {
		if cc := r.Header["Cache-Control"]; len(cc) > 0 {
			if m.provisioned {
				if matchesCompiledCacheControl(cc, m.compiledBypass) {
					return false
				}
			} else if matchesCacheControl(cc, m.BypassCacheControl) {
				return false
			}
		}
	}
	if ranges := r.Header["Range"]; len(ranges) > 0 {
		value := ranges[0]
		if len(ranges) > 1 {
			value = strings.Join(ranges, ",")
		}
		if value != "" {
			spec, ok := parseCacheableRange(value)
			if !m.CacheRangeRequests || r.Header.Get("If-Range") != "" || !ok {
				return false
			}
			*r = *r.WithContext(cacherange.WithContext(r.Context(), spec))
		}
	}
	requestPath := r.URL.Path
	if m.provisioned {
		if m.groupIsAnd {
			for i := range m.compiledGroups {
				if !matchCompiledGroup(requestPath, &m.compiledGroups[i]) {
					return false
				}
			}
			return true
		}
		for i := range m.compiledGroups {
			if matchCompiledGroup(requestPath, &m.compiledGroups[i]) {
				return true
			}
		}
		return false
	}
	groupIsAnd := m.Conditions.GroupOperator == "AND"
	for gi, group := range m.Conditions.Groups {
		var compiledRow []*regexp.Regexp
		if gi < len(m.compiled) {
			compiledRow = m.compiled[gi]
		}
		matched := matchUncompiledGroup(requestPath, group, compiledRow)
		if groupIsAnd && !matched {
			return false
		}
		if !groupIsAnd && matched {
			return true
		}
	}
	return groupIsAnd
}

func matchCompiledGroup(requestPath string, group *compiledGroup) bool {
	if group.isAnd {
		for i := range group.rules {
			if !matchCompiledRule(requestPath, &group.rules[i]) {
				return false
			}
		}
		return true
	}
	for i := range group.rules {
		if matchCompiledRule(requestPath, &group.rules[i]) {
			return true
		}
	}
	return false
}

func matchCompiledRule(requestPath string, rule *compiledRule) bool {
	switch rule.ruleType {
	case "ALL":
		return true
	case "EXTENSION":
		ext := fastPathExtLower(requestPath)
		if ext == "" {
			return false
		}
		if rule.extSet != nil {
			_, ok := rule.extSet[ext]
			return ok
		}
		for _, candidate := range rule.values {
			if ext == candidate {
				return true
			}
		}
	case "PATH_PREFIX":
		for _, candidate := range rule.values {
			if strings.HasPrefix(requestPath, candidate) {
				return true
			}
		}
	case "PATH_REGEX":
		return rule.regex != nil && rule.regex.MatchString(requestPath)
	}
	return false
}

func matchUncompiledGroup(requestPath string, group policy.CacheConditionGroup, compiledRow []*regexp.Regexp) bool {
	isAnd := group.Operator == "AND"
	for ri, rule := range group.Rules {
		var re *regexp.Regexp
		if ri < len(compiledRow) {
			re = compiledRow[ri]
		}
		matched := (Matcher{}).matchRule(requestPath, rule, re)
		if isAnd && !matched {
			return false
		}
		if !isAnd && matched {
			return true
		}
	}
	return isAnd
}

func fastPathExtLower(p string) string {
	for i := len(p) - 1; i >= 0 && p[i] != '/'; i-- {
		if p[i] == '.' {
			ext := p[i+1:]
			for j := 0; j < len(ext); j++ {
				if c := ext[j]; c >= 'A' && c <= 'Z' || c >= 0x80 {
					return strings.ToLower(ext)
				}
			}
			return ext
		}
	}
	return ""
}

func normalizeDirective(s string) string {
	s = strings.TrimSpace(s)
	needsClean := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || (c >= 'A' && c <= 'Z') || c >= 0x80 {
			needsClean = true
			break
		}
	}
	if !needsClean {
		return s
	}
	return strings.ToLower(strings.ReplaceAll(s, " ", ""))
}

func matchesCompiledCacheControl(values []string, configured []bypassDirective) bool {
	for _, header := range values {
		for len(header) > 0 {
			part := header
			if comma := strings.IndexByte(header, ','); comma >= 0 {
				part = header[:comma]
				header = header[comma+1:]
			} else {
				header = ""
			}
			part = normalizeDirective(part)
			if part == "" {
				continue
			}
			name := part
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				name = part[:eq]
			}
			for _, candidate := range configured {
				if part == candidate.full || (!candidate.hasEquals && name == candidate.full) {
					return true
				}
			}
		}
	}
	return false
}

func matchesCacheControl(values, configured []string) bool {
	for _, part := range strings.Split(strings.Join(values, ","), ",") {
		part = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(part), " ", ""))
		name := strings.SplitN(part, "=", 2)[0]
		for _, candidate := range configured {
			candidate = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(candidate), " ", ""))
			if part == candidate || (!strings.Contains(candidate, "=") && name == candidate) {
				return true
			}
		}
	}
	return false
}

func cacheableRange(value string) bool {
	_, ok := parseCacheableRange(value)
	return ok
}

func parseCacheableRange(value string) (cacherange.Spec, bool) {
	unit, interval, ok := strings.Cut(strings.TrimSpace(value), "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(unit), "bytes") || strings.Contains(interval, ",") {
		return cacherange.Spec{}, false
	}
	startText, endText, ok := strings.Cut(strings.TrimSpace(interval), "-")
	if !ok {
		return cacherange.Spec{}, false
	}
	startText = strings.TrimSpace(startText)
	endText = strings.TrimSpace(endText)
	// Suffix range: bytes=-500 selects the final 500 bytes of the
	// representation. The bound is resolved against the content length when
	// the cached body is served, because the matcher does not know the
	// representation length up front.
	if startText == "" {
		if endText == "" {
			return cacherange.Spec{}, false
		}
		suffix, err := strconv.ParseUint(endText, 10, 64)
		return cacherange.Spec{SuffixLength: suffix}, err == nil && suffix > 0
	}
	start, err := strconv.ParseUint(startText, 10, 64)
	if err != nil {
		return cacherange.Spec{}, false
	}
	if endText == "" {
		// Open-ended range (bytes=500-) is not cacheable: the response has no
		// fixed end bound and cannot be served from a stored full representation.
		return cacherange.Spec{}, false
	}
	end, err := strconv.ParseUint(endText, 10, 64)
	return cacherange.Spec{Start: start, End: end}, err == nil && end >= start
}

func (Matcher) matchRule(requestPath string, rule policy.CacheConditionRule, compiled *regexp.Regexp) bool {
	switch rule.Type {
	case "ALL":
		return true
	case "EXTENSION":
		extension := strings.TrimPrefix(strings.ToLower(path.Ext(requestPath)), ".")
		for _, candidate := range rule.Values {
			if extension == candidate {
				return true
			}
		}
	case "PATH_PREFIX":
		for _, candidate := range rule.Values {
			if strings.HasPrefix(requestPath, candidate) {
				return true
			}
		}
	case "PATH_REGEX":
		return compiled != nil && compiled.MatchString(requestPath)
	}
	return false
}

func combine(operator string, values []bool) bool {
	if operator == "AND" {
		for _, value := range values {
			if !value {
				return false
			}
		}
		return true
	}
	for _, value := range values {
		if value {
			return true
		}
	}
	return false
}

var _ caddy.Provisioner = (*Matcher)(nil)
var _ caddyhttp.RequestMatcher = (*Matcher)(nil)
