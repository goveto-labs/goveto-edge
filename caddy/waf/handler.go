package waf

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/google/uuid"
	"github.com/oschwald/geoip2-golang"
	"go.uber.org/zap"

	"goveto-edge/internal/policy"
)

const (
	rateBackendInitialBackoff = time.Second
	rateBackendMaxBackoff     = 30 * time.Second
)

type Handler struct {
	SiteID          string           `json:"site_id"`
	ChallengeSecret string           `json:"challenge_secret,omitempty"`
	WAF             policy.WAFPolicy `json:"waf"`

	ruleSets       []compiledRuleSet
	inspectBody    bool
	needsClientIP  bool
	challengeKey   []byte
	trustedProxies []netip.Prefix
	geo            *geoip2.Reader
	distributed    distributedStore
	distributedErr error
	rateBackend    *rateBackendState
	logger         *zap.Logger
}

type rateBackendState struct {
	mu         sync.Mutex
	store      distributedStore
	err        error
	retryAt    time.Time
	failures   int
	probing    bool
	generation uint64
}

type compiledRuleSet struct {
	ID    string
	Name  string
	rules []compiledRule
}

type compiledRule struct {
	policy.WAFRule
	conditions compiledConditions
	limiter    *counterStore
}

type compiledConditions struct {
	operator string
	groups   []compiledConditionGroup
}

type compiledConditionGroup struct {
	operator   string
	conditions []compiledCondition
}

type wafFieldID uint8

const (
	fieldUnknown wafFieldID = iota
	fieldMethod
	fieldHost
	fieldPath
	fieldRawQuery
	fieldQuery
	fieldQueryValues
	fieldRequestTarget
	fieldHeader
	fieldCookie
	fieldBody
	fieldClientIP
	fieldUserAgent
	fieldCountry
	fieldRegion
)

type wafOpID uint8

const (
	opUnknown wafOpID = iota
	opExists
	opEquals
	opContains
	opPrefix
	opSuffix
	opRegex
	opIn
	opCIDR
)

type compiledCondition struct {
	policy.WAFCondition
	fieldID         wafFieldID
	opID            wafOpID
	canonicalHeader string
	lowerValue      string
	valueASCII      bool
	inValues        []string
	inValuesASCII   bool
	inSet           map[string]struct{}
	regex           *regexp.Regexp
	regexEmptyMatch bool
	prefilter       regexPrefilter
	cidrs           []netip.Prefix
	bodyFieldKey    string
}

type queryEntry struct {
	key   string
	value string
}

type requestData struct {
	handler          *Handler
	request          *http.Request
	body             string
	bodyValues       []requestCandidate
	ip               string
	ipResolved       bool
	country          string
	region           string
	queryParsed      bool
	singleQuery      [1]queryEntry
	queryEntries     []queryEntry
	queryMap         url.Values
	requestURICached string
	requestURISet    bool
}

func (d *requestData) clientIP() string {
	if !d.ipResolved {
		if d.ip == "" && d.handler != nil {
			d.ip = d.handler.clientIP(d.request)
		}
		d.ipResolved = true
	}
	return d.ip
}

func (d *requestData) requestURI() string {
	if !d.requestURISet {
		d.requestURICached = d.request.URL.RequestURI()
		d.requestURISet = true
	}
	return d.requestURICached
}

func (d *requestData) ensureQuery() {
	if d.queryParsed {
		return
	}
	d.queryParsed = true
	raw := d.request.URL.RawQuery
	if raw == "" {
		return
	}
	// Fast path: single parameter without '&' avoids map allocation + sorting.
	if strings.IndexByte(raw, '&') < 0 && strings.IndexByte(raw, ';') < 0 {
		key, value, _ := strings.Cut(raw, "=")
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		} else {
			return
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		} else {
			return
		}
		d.singleQuery[0] = queryEntry{key: key, value: value}
		d.queryEntries = d.singleQuery[:1]
		return
	}
	query := d.request.URL.Query()
	d.queryMap = query
	if len(query) == 0 {
		return
	}
	names := sortedQueryNames(query)
	entries := make([]queryEntry, 0, len(names))
	for _, name := range names {
		for _, value := range query[name] {
			entries = append(entries, queryEntry{key: name, value: value})
		}
	}
	d.queryEntries = entries
}

func (d *requestData) queryParam(name string) string {
	d.ensureQuery()
	if d.queryMap != nil {
		return d.queryMap.Get(name)
	}
	for _, entry := range d.queryEntries {
		if entry.key == name {
			return entry.value
		}
	}
	return ""
}

type wafDecision struct {
	id             string
	action         string
	status         int
	response       policy.WAFResponse
	redirectURL    string
	redirectStatus int
	tag            string
	source         string
	match          string
	retry          time.Duration
}

type rateBackendError struct {
	ruleID string
	err    error
}

func (e *rateBackendError) Error() string { return e.err.Error() }
func (e *rateBackendError) Unwrap() error { return e.err }

// readCloser pairs a Reader with a Closer so a partially buffered request
// body can stream its unbuffered remainder through to the upstream.
type readCloser struct {
	io.Reader
	io.Closer
}

//go:embed templates/*.html templates/*.js
var pageFiles embed.FS

var pageTemplates = template.Must(template.ParseFS(pageFiles, "templates/*.html"))

func init() {
	uuid.EnableRandPool()
	caddy.RegisterModule(Handler{})
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.goveto_waf", New: func() caddy.Module { return new(Handler) }}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	h.logger = ctx.Logger(h)
	h.distributed = nil
	h.distributedErr = nil
	h.rateBackend = nil
	h.trustedProxies = nil
	h.inspectBody = false
	h.needsClientIP = false
	if h.SiteID == "" {
		return fmt.Errorf("site_id is required")
	}
	if err := h.WAF.NormalizeAndValidate(); err != nil {
		return fmt.Errorf("invalid WAF policy: %w", err)
	}
	if h.WAF.TrustedProxyChain {
		h.trustedProxies = make([]netip.Prefix, 0, len(h.WAF.TrustedProxies))
		for _, value := range h.WAF.TrustedProxies {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return fmt.Errorf("compile trusted proxy %q: %w", value, err)
			}
			h.trustedProxies = append(h.trustedProxies, prefix)
		}
	}
	if h.WAF.NeedsGeoIP() {
		if h.WAF.GeoIPDatabase == "" {
			return errors.New("GeoIP database is required for COUNTRY or REGION rules")
		}
		geo, err := geoip2.Open(h.WAF.GeoIPDatabase)
		if err != nil {
			return fmt.Errorf("open WAF GeoIP database: %w", err)
		}
		h.geo = geo
	}
	if h.hasCaptchaRule() {
		key, err := decodeChallengeSecret(h.ChallengeSecret)
		if err != nil {
			return err
		}
		h.challengeKey = key
	}
	h.ruleSets = make([]compiledRuleSet, 0, len(h.WAF.RuleSets))
	needsRedisRate := false
	for _, set := range h.WAF.RuleSets {
		if !set.Enabled {
			continue
		}
		compiledSet := compiledRuleSet{ID: set.ID, Name: set.Name}
		for _, rule := range set.Rules {
			if !rule.Enabled {
				continue
			}
			compiled, err := compileRule(rule)
			if err != nil {
				return fmt.Errorf("compile rule %s: %w", rule.ID, err)
			}
			if rule.Type == policy.WAFRuleTypeRateLimit {
				compiled.limiter = limiterFor(h.SiteID, rule.ID)
				h.needsClientIP = true
				if rule.Backend == "REDIS" {
					needsRedisRate = true
				}
			}
			if rule.Action.Type == policy.WAFActionCaptcha {
				h.needsClientIP = true
			}
			for _, group := range rule.Conditions.Groups {
				for _, condition := range group.Conditions {
					if condition.Field == "BODY" {
						h.inspectBody = true
					}
					if condition.Field == "CLIENT_IP" {
						h.needsClientIP = true
					}
				}
			}
			compiledSet.rules = append(compiledSet.rules, compiled)
		}
		h.ruleSets = append(h.ruleSets, compiledSet)
	}
	if needsRedisRate || h.hasCaptchaRule() {
		h.distributed, h.distributedErr = configuredRedisStore()
	}
	if needsRedisRate {
		h.rateBackend = &rateBackendState{store: h.distributed}
		if h.distributedErr != nil {
			h.rateBackend.err = h.distributedErr
			h.rateBackend.failures = 1
			h.rateBackend.retryAt = time.Now().Add(rateBackendInitialBackoff)
			if h.logger != nil {
				h.logger.Warn("Redis WAF rate-limit backend unavailable",
					zap.String("site_id", h.SiteID), zap.Error(h.distributedErr))
			}
		}
	}
	return nil
}

func (h *Handler) Cleanup() error {
	if h.geo != nil {
		return h.geo.Close()
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	stripReservedWAFHeaders(r.Header)
	existingIDs := r.Header["X-Request-Id"]
	var rawID string
	if len(existingIDs) > 0 {
		rawID = existingIDs[0]
	}
	requestID := normalizedRequestID(rawID)
	var idSlice []string
	if len(existingIDs) == 1 && rawID == requestID {
		idSlice = existingIDs[:1:1]
	} else {
		idSlice = []string{requestID}[:1:1]
		r.Header["X-Request-Id"] = idSlice
	}
	w.Header()["X-Request-Id"] = idSlice

	data := requestData{handler: h, request: r}
	if h.geo != nil {
		ipStr := data.clientIP()
		if ip, err := parseAddress(ipStr); err == nil {
			if record, lookupErr := h.geo.City(net.IP(ip.AsSlice())); lookupErr == nil {
				data.country = strings.ToUpper(record.Country.IsoCode)
				if len(record.Subdivisions) > 0 {
					data.region = strings.ToUpper(record.Subdivisions[0].IsoCode)
					if data.country != "" && data.region != "" {
						data.region = data.country + "-" + data.region
					}
				}
			}
		}
	}
	if h.WAF.Enabled && h.inspectBody && r.Body != nil {
		if encodings := r.Header["Content-Encoding"]; len(encodings) > 0 {
			if encoding := strings.TrimSpace(encodings[0]); encoding != "" && !strings.EqualFold(encoding, "identity") {
				w.Header().Set("Cache-Control", "private, no-store")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				setSecurityEvent(w.Header(), "BLOCK", "request-body-encoding", "body_inspection", "unsupported_content_encoding")
				http.Error(w, "unsupported request body encoding", http.StatusUnsupportedMediaType)
				return nil
			}
		}
		if r.Body != http.NoBody {
			limit := h.WAF.BodyInspectLimitBytes
			body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
			if err != nil {
				return err
			}
			if int64(len(body)) > limit {
				if h.WAF.BodyOverLimitAction == policy.WAFBodyOverLimitBlock {
					_ = r.Body.Close()
					w.Header().Set("Cache-Control", "private, no-store")
					w.Header().Set("X-Content-Type-Options", "nosniff")
					setSecurityEvent(w.Header(), "BLOCK", "request-body-limit", "body_inspection", "body_too_large")
					http.Error(w, http.StatusText(http.StatusRequestEntityTooLarge), http.StatusRequestEntityTooLarge)
					return nil
				}
				// PARTIAL: inspect only the head of the body and stream the full
				// request through to the upstream so large uploads keep working.
				r.Body = readCloser{Reader: io.MultiReader(bytes.NewReader(body), r.Body), Closer: r.Body}
				data.body = string(body[:limit])
			} else {
				if err = r.Body.Close(); err != nil {
					return err
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
				data.body = string(body)
			}
			if len(data.body) > 0 {
				if ct := r.Header["Content-Type"]; len(ct) > 0 && ct[0] != "" {
					data.bodyValues = decodedBodyCandidates(ct[0], data.body)
				}
			}
		}
	}

	if h.WAF.Enabled {
		soft, terminal, err := h.evaluateWAF(&data)
		if err != nil {
			var backendErr *rateBackendError
			if errors.As(err, &backendErr) {
				setSecurityEvent(w.Header(), "ERROR", backendErr.ruleID, "rate_limit", "backend_unavailable")
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return nil
			}
			return err
		}
		for _, decision := range soft {
			if decision.action == policy.WAFActionTag {
				appendTag(r.Header, "X-Goveto-WAF-Tags", decision.tag)
			}
		}
		if terminal != nil {
			if terminal.retry > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(terminal.retry.Seconds()+0.5))))
			}
			if terminal.action == policy.WAFActionAllow {
				setSecurityEvent(w.Header(), "ALLOW", terminal.id, terminal.source, terminal.match)
				return next.ServeHTTP(w, r)
			}
			if terminal.action == policy.WAFActionCaptcha && h.hasClearance(r, terminal.id, data.clientIP()) {
				setSecurityEvent(w.Header(), "CAPTCHA-PASS", terminal.id, terminal.source, terminal.match)
				return next.ServeHTTP(w, r)
			}
			return h.executeDecision(w, r, data.clientIP(), *terminal)
		}
		if len(soft) > 0 {
			decision := soft[0]
			setSecurityEvent(w.Header(), decision.action, decision.id, decision.source, decision.match)
		}
	}
	return next.ServeHTTP(w, r)
}

func stripReservedWAFHeaders(header http.Header) {
	for name := range header {
		if len(name) >= 12 && (len(name) == 12 || name[12] == '-') && hasPrefixFoldASCII(name, "x-goveto-waf") {
			delete(header, name)
		}
	}
}

func (h *Handler) evaluateWAF(data *requestData) ([]wafDecision, *wafDecision, error) {
	var soft []wafDecision
	for setIndex := range h.ruleSets {
		set := &h.ruleSets[setIndex]
		for ruleIndex := range set.rules {
			rule := &set.rules[ruleIndex]
			matched, detail, retry, err := h.matchRulePtr(data, rule)
			if err != nil {
				return nil, nil, err
			}
			if !matched {
				continue
			}
			decision := decisionForRule(*set, *rule, detail, retry)
			if decision.action == policy.WAFActionMonitor || decision.action == policy.WAFActionTag {
				soft = append(soft, decision)
				continue
			}
			return soft, &decision, nil
		}
	}
	return soft, nil, nil
}

func (h *Handler) matchRule(data requestData, rule *compiledRule) (bool, string, time.Duration, error) {
	data.handler = h
	return h.matchRulePtr(&data, rule)
}

func (h *Handler) matchRulePtr(data *requestData, rule *compiledRule) (bool, string, time.Duration, error) {
	if rule.Type == policy.WAFRuleTypeRateLimit {
		if len(rule.conditions.groups) > 0 {
			matched, detail := rule.conditions.match(data)
			if !matched {
				return false, "", 0, nil
			}
			_ = detail
		}
		key := rateKey(rule.WAFRule, data)
		allowed, retry, err := h.allowRate(data.request, rule, key, time.Now())
		if err != nil {
			return false, "", 0, &rateBackendError{ruleID: rule.ID, err: err}
		}
		return !allowed, "rate=" + rule.Key, retry, nil
	}
	matched, detail := rule.conditions.match(data)
	return matched, detail, 0, nil
}

func (h *Handler) allowRate(r *http.Request, rule *compiledRule, key string, now time.Time) (bool, time.Duration, error) {
	if rule.Backend != "REDIS" {
		allowed, retry := rule.limiter.allow(key, now, rule.WAFRule)
		return allowed, retry, nil
	}

	store, backendErr, probe, generation := h.acquireRateBackend(now)
	if backendErr == nil || probe {
		if probe {
			backendErr = nil
		}
		if store == nil {
			store, backendErr = configuredRedisStore()
		}
		if backendErr == nil {
			allowed, retry, err := store.Allow(r.Context(), h.SiteID, rule.ID, key, rule.WAFRule)
			if err == nil {
				if probe {
					h.recoverRateBackend(store, generation, rule.ID)
				}
				return allowed, retry, nil
			}
			backendErr = err
		}
		h.failRateBackend(backendErr, now, generation, probe, rule.ID)
	}
	if backendErr == nil {
		backendErr = errors.New("Redis rate-limit backend is unavailable")
	}
	switch rule.FailureMode {
	case "OPEN":
		return true, 0, nil
	case "LOCAL":
		allowed, retry := rule.limiter.allow(key, now, rule.WAFRule)
		return allowed, retry, nil
	default:
		return false, 0, fmt.Errorf("Redis rate-limit backend is unavailable: %w", backendErr)
	}
}

func (h *Handler) acquireRateBackend(now time.Time) (distributedStore, error, bool, uint64) {
	if h.rateBackend == nil {
		return nil, errors.New("Redis rate-limit backend is not initialized"), false, 0
	}
	state := h.rateBackend
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.err == nil {
		return state.store, nil, false, state.generation
	}
	if state.probing || now.Before(state.retryAt) {
		return nil, state.err, false, state.generation
	}
	state.probing = true
	return state.store, state.err, true, state.generation
}

func (h *Handler) failRateBackend(err error, now time.Time, generation uint64, probe bool, ruleID string) {
	state := h.rateBackend
	state.mu.Lock()
	if state.generation != generation || (!probe && state.err != nil) {
		state.mu.Unlock()
		return
	}
	state.failures++
	state.err = err
	state.retryAt = now.Add(rateBackendBackoff(state.failures))
	state.probing = false
	state.generation++
	delay := state.retryAt.Sub(now)
	state.mu.Unlock()
	if h.logger != nil {
		h.logger.Warn("Redis WAF rate-limit request failed; circuit opened",
			zap.String("site_id", h.SiteID), zap.String("rule_id", ruleID),
			zap.Duration("retry_after", delay), zap.Error(err))
	}
}

func (h *Handler) recoverRateBackend(store distributedStore, generation uint64, ruleID string) {
	state := h.rateBackend
	state.mu.Lock()
	if state.generation != generation || !state.probing {
		state.mu.Unlock()
		return
	}
	state.store = store
	state.err = nil
	state.retryAt = time.Time{}
	state.failures = 0
	state.probing = false
	state.generation++
	state.mu.Unlock()
	if h.logger != nil {
		h.logger.Info("Redis WAF rate-limit backend recovered",
			zap.String("site_id", h.SiteID), zap.String("rule_id", ruleID))
	}
}

func rateBackendBackoff(failures int) time.Duration {
	delay := rateBackendInitialBackoff
	for attempt := 1; attempt < failures && delay < rateBackendMaxBackoff; attempt++ {
		delay *= 2
	}
	return min(delay, rateBackendMaxBackoff)
}

func decisionForRule(set compiledRuleSet, rule compiledRule, detail string, retry time.Duration) wafDecision {
	action := rule.Action
	return wafDecision{
		id: rule.ID, action: action.Type, status: action.StatusCode, response: action.Response,
		redirectURL: action.RedirectURL, redirectStatus: action.RedirectStatus, tag: action.Tag,
		source: "ruleset:" + set.ID, match: detail, retry: retry,
	}
}

func (h Handler) executeDecision(w http.ResponseWriter, r *http.Request, ip string, decision wafDecision) error {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	setSecurityEvent(w.Header(), decision.action, decision.id, decision.source, decision.match)
	switch decision.action {
	case policy.WAFActionShowPage:
		w.Header().Set("X-Goveto-WAF", "BLOCK")
		writeWAFResponse(w, decision.status, decision.id, decision.response)
	case policy.WAFActionBlock:
		w.Header().Set("X-Goveto-WAF", "BLOCK")
		w.WriteHeader(decision.status)
	case policy.WAFActionRedirect:
		w.Header().Set("X-Goveto-WAF", "REDIRECT")
		http.Redirect(w, r, decision.redirectURL, decision.redirectStatus)
	case policy.WAFActionCaptcha:
		w.Header().Set("X-Goveto-WAF", "CAPTCHA")
		if h.completeChallenge(w, r, decision.id, ip) {
			return nil
		}
		token, err := h.challengeToken(decision.id, r, ip)
		if err != nil {
			var limited *challengeGenerationLimitError
			switch {
			case errors.As(err, &limited):
				w.Header().Set("Retry-After", strconv.Itoa(max(1, int(limited.retryAfter.Round(time.Second)/time.Second))))
				w.Header().Set("X-Goveto-WAF-Challenge", "rate_limited")
				http.Error(w, http.StatusText(http.StatusTooManyRequests), http.StatusTooManyRequests)
				return nil
			case errors.Is(err, errPoWGenerationBusy):
				w.Header().Set("Retry-After", "1")
				w.Header().Set("X-Goveto-WAF-Challenge", "busy")
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return nil
			case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
				return nil
			}
			return err
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; worker-src blob:")
		page, err := renderPage("captcha.html", struct {
			Token        string
			WorkerSource template.JS
		}{Token: token, WorkerSource: powWorkerSourceJSON})
		if err != nil {
			return err
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, page)
	}
	return nil
}

func setSecurityEvent(header http.Header, action, ruleID, source, match string) {
	header.Set("X-Goveto-WAF", action)
	header.Set("X-Goveto-WAF-Rule", ruleID)
	header.Set("X-Goveto-WAF-Source", source)
	header.Set("X-Goveto-WAF-Match", match)
}

func normalizedRequestID(value string) string {
	if isCanonicalUUID(value) {
		return value
	}
	value = strings.TrimSpace(value)
	if isCanonicalUUID(value) {
		return value
	}
	if value != "" {
		if parsed, err := uuid.Parse(value); err == nil {
			return parsed.String()
		}
	}
	return uuid.NewString()
}

func isCanonicalUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func hasSuffixFoldASCII(s, lowerSuffix string) bool {
	if len(s) < len(lowerSuffix) {
		return false
	}
	offset := len(s) - len(lowerSuffix)
	for i := 0; i < len(lowerSuffix); i++ {
		b := s[offset+i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerSuffix[i] {
			return false
		}
	}
	return true
}

func equalFoldASCIILower(s, lowerTarget string) bool {
	if len(s) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(lowerTarget); i++ {
		b := s[i]
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		if b != lowerTarget[i] {
			return false
		}
	}
	return true
}

func remoteHost(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return host
	}
	return strings.Trim(strings.TrimSpace(address), "[]")
}

func parseAddress(value string) (netip.Addr, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(remoteHost(value)))
	if err != nil {
		return netip.Addr{}, err
	}
	return address.Unmap(), nil
}

func (h *Handler) clientIP(request *http.Request) string {
	direct, err := parseAddress(request.RemoteAddr)
	if err != nil {
		return remoteHost(request.RemoteAddr)
	}
	if !h.WAF.TrustedProxyChain || !containsPrefix(h.trustedProxies, direct) {
		return direct.String()
	}
	chain := strings.Split(strings.Join(request.Header.Values("X-Forwarded-For"), ","), ",")
	current := direct
	for index := len(chain) - 1; index >= 0; index-- {
		candidate, parseErr := parseAddress(chain[index])
		if parseErr != nil {
			return direct.String()
		}
		current = candidate
		if !containsPrefix(h.trustedProxies, candidate) {
			return candidate.String()
		}
	}
	return current.String()
}

func containsPrefix(prefixes []netip.Prefix, address netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func writeWAFResponse(w http.ResponseWriter, status int, ruleID string, response policy.WAFResponse) {
	body := response.Body
	contentType := "text/html; charset=utf-8"
	switch response.Type {
	case policy.WAFResponseHTML:
	case policy.WAFResponseText:
		contentType = "text/plain; charset=utf-8"
	case policy.WAFResponseJSON:
		contentType = "application/json; charset=utf-8"
	default:
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		body, _ = renderPage("block.html", struct {
			Status int
			RuleID string
		}{Status: status, RuleID: ruleID})
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func appendTag(header http.Header, name, tag string) {
	for _, value := range header.Values(name) {
		for _, existing := range strings.Split(value, ",") {
			if strings.TrimSpace(existing) == tag {
				return
			}
		}
	}
	header.Add(name, tag)
}

func renderPage(name string, data any) (string, error) {
	var output bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&output, name, data); err != nil {
		return "", err
	}
	return output.String(), nil
}

func compileRule(rule policy.WAFRule) (compiledRule, error) {
	result := compiledRule{WAFRule: rule}
	conditions, err := compileConditions(rule.Conditions)
	if err != nil {
		return result, err
	}
	result.conditions = conditions
	return result, nil
}

func compileConditions(conditions policy.WAFConditions) (compiledConditions, error) {
	result := compiledConditions{operator: conditions.Operator, groups: make([]compiledConditionGroup, 0, len(conditions.Groups))}
	for _, group := range conditions.Groups {
		compiledGroup := compiledConditionGroup{operator: group.Operator, conditions: make([]compiledCondition, 0, len(group.Conditions))}
		for _, condition := range group.Conditions {
			compiled, err := compileCondition(condition)
			if err != nil {
				return result, err
			}
			compiledGroup.conditions = append(compiledGroup.conditions, compiled)
		}
		result.groups = append(result.groups, compiledGroup)
	}
	return result, nil
}

func parseFieldID(field string) wafFieldID {
	switch field {
	case "METHOD":
		return fieldMethod
	case "HOST":
		return fieldHost
	case "PATH":
		return fieldPath
	case "RAW_QUERY":
		return fieldRawQuery
	case "QUERY":
		return fieldQuery
	case "QUERY_VALUES":
		return fieldQueryValues
	case "REQUEST_TARGET":
		return fieldRequestTarget
	case "HEADER":
		return fieldHeader
	case "COOKIE":
		return fieldCookie
	case "BODY":
		return fieldBody
	case "CLIENT_IP":
		return fieldClientIP
	case "USER_AGENT":
		return fieldUserAgent
	case "COUNTRY":
		return fieldCountry
	case "REGION":
		return fieldRegion
	default:
		return fieldUnknown
	}
}

func parseOpID(op string) wafOpID {
	switch op {
	case "EXISTS":
		return opExists
	case "EQUALS":
		return opEquals
	case "CONTAINS":
		return opContains
	case "PREFIX":
		return opPrefix
	case "SUFFIX":
		return opSuffix
	case "REGEX":
		return opRegex
	case "IN":
		return opIn
	case "CIDR":
		return opCIDR
	default:
		return opUnknown
	}
}

func compileCondition(condition policy.WAFCondition) (compiledCondition, error) {
	result := compiledCondition{
		WAFCondition: condition,
		fieldID:      parseFieldID(condition.Field),
		opID:         parseOpID(condition.Operator),
	}
	if result.fieldID == fieldHeader {
		result.canonicalHeader = http.CanonicalHeaderKey(condition.FieldName)
	}
	if result.fieldID == fieldBody && condition.FieldName != "" {
		result.bodyFieldKey = "BODY:" + condition.FieldName
	}
	if !condition.CaseSensitive && result.opID != opRegex && result.opID != opCIDR {
		result.lowerValue = strings.ToLower(condition.Value)
		result.valueASCII = isASCIIString(result.lowerValue)
	}
	if result.opID == opIn && len(condition.Values) > 0 {
		result.inValues = make([]string, len(condition.Values))
		allASCII := true
		for i, v := range condition.Values {
			if !condition.CaseSensitive {
				v = strings.ToLower(v)
				if !isASCIIString(v) {
					allASCII = false
				}
			}
			result.inValues[i] = v
		}
		result.inValuesASCII = allASCII
		if len(result.inValues) > 4 {
			set := make(map[string]struct{}, len(result.inValues))
			for _, v := range result.inValues {
				set[v] = struct{}{}
			}
			result.inSet = set
		}
	}
	if result.opID == opRegex {
		pattern := condition.Value
		if !condition.CaseSensitive {
			pattern = "(?i)" + pattern
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return result, err
		}
		result.regex = compiled
		result.regexEmptyMatch = compiled.MatchString("")
		result.prefilter = buildRegexPrefilter(pattern)
	}
	if result.opID == opCIDR {
		for _, value := range condition.Values {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return result, err
			}
			result.cidrs = append(result.cidrs, prefix)
		}
	}
	return result, nil
}

type requestCandidate struct {
	name      string
	value     string
	sensitive bool
}

func (c *compiledConditions) match(data *requestData) (bool, string) {
	isAnd := c.operator == "AND"
	var firstDetail string
	for index := range c.groups {
		matched, detail := c.groups[index].match(data)
		if matched && firstDetail == "" {
			firstDetail = detail
		}
		if !isAnd && matched {
			return true, detail
		}
		if isAnd && !matched {
			return false, ""
		}
	}
	return isAnd, firstDetail
}

func (g *compiledConditionGroup) match(data *requestData) (bool, string) {
	isAnd := g.operator == "AND"
	var firstDetail string
	for index := range g.conditions {
		matched, detail := g.conditions[index].match(data)
		if matched && firstDetail == "" {
			firstDetail = detail
		}
		if !isAnd && matched {
			return true, detail
		}
		if isAnd && !matched {
			return false, ""
		}
	}
	return isAnd, firstDetail
}

func (r *compiledCondition) formatMatch(name, value string, sensitive bool) string {
	matchedValue := value
	if r.opID == opRegex && r.regex != nil {
		matchedValue = r.regex.FindString(value)
	}
	return "variable=" + name + ";match=" + sanitizeMatchText(matchedValue, sensitive)
}

func (r *compiledCondition) matchSingle(name, value string) (bool, string) {
	if r.matchValue(value) {
		if r.Negate {
			return false, ""
		}
		return true, r.formatMatch(name, value, sensitiveMatchKey(name))
	}
	if r.Negate {
		return true, "negated=" + r.Field
	}
	return false, ""
}

func (r *compiledCondition) match(data *requestData) (bool, string) {
	req := data.request
	switch r.fieldID {
	case fieldMethod:
		return r.matchSingle("METHOD", req.Method)
	case fieldHost:
		return r.matchSingle("HOST", req.Host)
	case fieldPath:
		return r.matchSingle("PATH", req.URL.Path)
	case fieldRawQuery:
		return r.matchSingle("RAW_QUERY", req.URL.RawQuery)
	case fieldQuery:
		return r.matchSingle("QUERY:"+r.FieldName, data.queryParam(r.FieldName))
	case fieldQueryValues:
		if req.URL.RawQuery != "" {
			data.ensureQuery()
			for _, entry := range data.queryEntries {
				if r.matchValue(entry.value) {
					if r.Negate {
						return false, ""
					}
					return true, r.formatMatch("QUERY:"+entry.key, entry.value, sensitiveMatchKey(entry.key))
				}
			}
		}
	case fieldRequestTarget:
		target := data.requestURI()
		if r.matchValue(target) {
			if r.Negate {
				return false, ""
			}
			return true, r.formatMatch("REQUEST_TARGET", target, false)
		}
		if r.matchValue(req.URL.Path) {
			if r.Negate {
				return false, ""
			}
			return true, r.formatMatch("PATH", req.URL.Path, false)
		}
		if req.URL.RawQuery != "" {
			data.ensureQuery()
			for _, entry := range data.queryEntries {
				if r.matchValue(entry.value) {
					if r.Negate {
						return false, ""
					}
					return true, r.formatMatch("QUERY:"+entry.key, entry.value, sensitiveMatchKey(entry.key))
				}
			}
		}
	case fieldHeader:
		val := ""
		if vals := req.Header[r.canonicalHeader]; len(vals) > 0 {
			val = vals[0]
		}
		return r.matchSingle("HEADER:"+r.FieldName, val)
	case fieldCookie:
		val := ""
		if cookie, err := req.Cookie(r.FieldName); err == nil {
			val = cookie.Value
		}
		return r.matchSingle("COOKIE:"+r.FieldName, val)
	case fieldBody:
		if r.FieldName == "" {
			if r.matchValue(data.body) {
				if r.Negate {
					return false, ""
				}
				return true, r.formatMatch("BODY", data.body, false)
			}
			for _, candidate := range data.bodyValues {
				if r.matchValue(candidate.value) {
					if r.Negate {
						return false, ""
					}
					return true, r.formatMatch(candidate.name, candidate.value, candidate.sensitive)
				}
			}
		} else {
			for _, candidate := range data.bodyValues {
				if candidate.name == r.bodyFieldKey && r.matchValue(candidate.value) {
					if r.Negate {
						return false, ""
					}
					return true, r.formatMatch(candidate.name, candidate.value, candidate.sensitive)
				}
			}
		}
	case fieldClientIP:
		return r.matchSingle("CLIENT_IP", data.clientIP())
	case fieldUserAgent:
		val := ""
		if vals := req.Header["User-Agent"]; len(vals) > 0 {
			val = vals[0]
		}
		return r.matchSingle("USER_AGENT", val)
	case fieldCountry:
		return r.matchSingle("COUNTRY", data.country)
	case fieldRegion:
		return r.matchSingle("REGION", data.region)
	}
	if r.Negate {
		return true, "negated=" + r.Field
	}
	return false, ""
}

func (r *compiledCondition) matchValue(actual string) bool {
	switch r.opID {
	case opExists:
		return actual != ""
	case opRegex:
		if r.regex == nil {
			return false
		}
		if len(actual) == 0 {
			return r.regexEmptyMatch
		}
		if !r.prefilter.mightMatch(actual) {
			return false
		}
		return r.regex.MatchString(actual)
	case opEquals:
		if r.CaseSensitive {
			return actual == r.Value
		}
		if r.valueASCII && isASCIIString(actual) {
			return equalFoldASCIILower(actual, r.lowerValue)
		}
		return strings.ToLower(actual) == r.lowerValue
	case opContains:
		if r.CaseSensitive {
			return strings.Contains(actual, r.Value)
		}
		if r.valueASCII && isASCIIString(actual) {
			return containsFoldASCIILower(actual, r.lowerValue)
		}
		return strings.Contains(strings.ToLower(actual), r.lowerValue)
	case opPrefix:
		if r.CaseSensitive {
			return strings.HasPrefix(actual, r.Value)
		}
		if r.valueASCII && isASCIIString(actual) {
			return hasPrefixFoldASCII(actual, r.lowerValue)
		}
		return strings.HasPrefix(strings.ToLower(actual), r.lowerValue)
	case opSuffix:
		if r.CaseSensitive {
			return strings.HasSuffix(actual, r.Value)
		}
		if r.valueASCII && isASCIIString(actual) {
			return hasSuffixFoldASCII(actual, r.lowerValue)
		}
		return strings.HasSuffix(strings.ToLower(actual), r.lowerValue)
	case opIn:
		if r.inSet != nil {
			key := actual
			if !r.CaseSensitive {
				key = strings.ToLower(actual)
			}
			_, ok := r.inSet[key]
			return ok
		}
		if r.CaseSensitive {
			for _, candidate := range r.inValues {
				if actual == candidate {
					return true
				}
			}
			return false
		}
		if r.inValuesASCII && isASCIIString(actual) {
			for _, candidate := range r.inValues {
				if equalFoldASCIILower(actual, candidate) {
					return true
				}
			}
			return false
		}
		lower := strings.ToLower(actual)
		for _, candidate := range r.inValues {
			if lower == candidate {
				return true
			}
		}
	case opCIDR:
		address, err := netip.ParseAddr(actual)
		if err == nil {
			for _, prefix := range r.cidrs {
				if prefix.Contains(address) {
					return true
				}
			}
		}
	}
	return false
}

func requestValues(condition policy.WAFCondition, data requestData) []requestCandidate {
	r := data.request
	single := func(name, value string) []requestCandidate {
		return []requestCandidate{{name: name, value: value, sensitive: sensitiveMatchKey(name)}}
	}
	switch condition.Field {
	case "METHOD":
		return single("METHOD", r.Method)
	case "HOST":
		return single("HOST", r.Host)
	case "PATH":
		return single("PATH", r.URL.Path)
	case "RAW_QUERY":
		return single("RAW_QUERY", r.URL.RawQuery)
	case "QUERY":
		return single("QUERY:"+condition.FieldName, r.URL.Query().Get(condition.FieldName))
	case "QUERY_VALUES":
		query := r.URL.Query()
		result := make([]requestCandidate, 0, len(query))
		for _, name := range sortedQueryNames(query) {
			for _, value := range query[name] {
				result = append(result, requestCandidate{name: "QUERY:" + name, value: value, sensitive: sensitiveMatchKey(name)})
			}
		}
		return result
	case "REQUEST_TARGET":
		result := []requestCandidate{{name: "REQUEST_TARGET", value: r.URL.RequestURI()}, {name: "PATH", value: r.URL.Path}}
		for _, candidate := range requestValues(policy.WAFCondition{Field: "QUERY_VALUES"}, data) {
			result = append(result, candidate)
		}
		return result
	case "HEADER":
		return single("HEADER:"+condition.FieldName, r.Header.Get(condition.FieldName))
	case "COOKIE":
		cookie, err := r.Cookie(condition.FieldName)
		if err == nil {
			return single("COOKIE:"+condition.FieldName, cookie.Value)
		}
		return single("COOKIE:"+condition.FieldName, "")
	case "BODY":
		if condition.FieldName == "" {
			return append(single("BODY", data.body), data.bodyValues...)
		}
		name := "BODY:" + condition.FieldName
		result := make([]requestCandidate, 0, len(data.bodyValues))
		for _, candidate := range data.bodyValues {
			if candidate.name == name {
				result = append(result, candidate)
			}
		}
		return result
	case "CLIENT_IP":
		return single("CLIENT_IP", data.clientIP())
	case "USER_AGENT":
		return single("USER_AGENT", r.UserAgent())
	case "COUNTRY":
		return single("COUNTRY", data.country)
	case "REGION":
		return single("REGION", data.region)
	}
	return nil
}

func rateKey(rule policy.WAFRule, data *requestData) string {
	switch rule.Key {
	case "CLIENT_IP":
		return data.clientIP()
	case "CLIENT_IP_PATH":
		return data.clientIP() + "\x00" + data.request.URL.Path
	case "PATH":
		return data.request.URL.Path
	case "HEADER":
		if value := data.request.Header.Get(rule.KeyName); value != "" {
			return value
		}
		return "missing:" + data.clientIP()
	case "COOKIE":
		if cookie, err := data.request.Cookie(rule.KeyName); err == nil {
			return cookie.Value
		}
		return "missing:" + data.clientIP()
	case "GLOBAL":
		return "global"
	}
	return ""
}

var secretMatchKey = regexp.MustCompile(`(?i)(?:authorization|cookie|password|passwd|secret|token|api[-_]?key|session|credential)`)
var longOpaqueValue = regexp.MustCompile(`[A-Za-z0-9_+/=-]{24,}`)

func sensitiveMatchKey(value string) bool { return secretMatchKey.MatchString(value) }

func sanitizeMatchText(value string, sensitive bool) string {
	if sensitive {
		return "[REDACTED]"
	}
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ';' {
			return ' '
		}
		return r
	}, value)
	value = strings.Join(strings.Fields(value), " ")
	value = longOpaqueValue.ReplaceAllString(value, "[REDACTED]")
	characters := []rune(value)
	if len(characters) > 96 {
		value = string(characters[:96]) + "..."
	}
	return value
}

func sortedQueryNames(values map[string][]string) []string {
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

type counterStore struct {
	mu         sync.Mutex
	entries    map[string]counter
	operations uint64
}

const maxLocalRateKeys = 4096

type counter struct {
	windowStart time.Time
	count       int
	lastSeen    time.Time
}

var limiterRegistry sync.Map

func limiterFor(siteID, ruleID string) *counterStore {
	key := siteID + "\x00" + ruleID
	value, _ := limiterRegistry.LoadOrStore(key, &counterStore{entries: map[string]counter{}})
	return value.(*counterStore)
}

func (s *counterStore) allow(key string, now time.Time, rule policy.WAFRule) (bool, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	window := time.Duration(rule.WindowSeconds) * time.Second
	entry, exists := s.entries[key]
	if !exists && len(s.entries) >= maxLocalRateKeys {
		var oldestKey string
		var oldestTime time.Time
		for candidate, value := range s.entries {
			if oldestKey == "" || value.lastSeen.Before(oldestTime) {
				oldestKey, oldestTime = candidate, value.lastSeen
			}
		}
		delete(s.entries, oldestKey)
	}
	entry.lastSeen = now
	if entry.windowStart.IsZero() || now.Sub(entry.windowStart) >= window {
		entry.windowStart, entry.count = now, 0
	}
	if entry.count >= rule.Requests+rule.Burst {
		s.entries[key] = entry
		return false, window - now.Sub(entry.windowStart)
	}
	entry.count++
	s.entries[key] = entry
	s.operations++
	if s.operations%1024 == 0 {
		for candidate, value := range s.entries {
			if now.Sub(value.lastSeen) > 2*window {
				delete(s.entries, candidate)
			}
		}
	}
	return true, 0
}

var _ caddy.Provisioner = (*Handler)(nil)
var _ caddy.CleanerUpper = (*Handler)(nil)
var _ caddyhttp.MiddlewareHandler = (*Handler)(nil)
