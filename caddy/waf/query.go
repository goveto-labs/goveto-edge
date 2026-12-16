package waf

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	maxQueryBytes  = 1 << 20
	maxQueryParams = 10000
)

var (
	errInvalidQuery = errors.New("invalid query")
	errQueryLimit   = errors.New("query limit exceeded")
	queryErrors     = prometheus.NewCounter(prometheus.CounterOpts{Name: "waf_query_parse_errors_total", Help: "Queries rejected for malformed encoding or syntax."})
	queryBlocks     = prometheus.NewCounter(prometheus.CounterOpts{Name: "waf_query_parse_blocks_total", Help: "Requests blocked during WAF query validation."})
	queryLimits     = prometheus.NewCounter(prometheus.CounterOpts{Name: "waf_query_limit_exceeded_total", Help: "Requests exceeding WAF query size or parameter limits."})
)

func registerQueryMetrics(registry *prometheus.Registry) error {
	for _, counter := range []prometheus.Counter{queryErrors, queryBlocks, queryLimits} {
		if err := registry.Register(counter); err != nil {
			var duplicate prometheus.AlreadyRegisteredError
			if !errors.As(err, &duplicate) || duplicate.ExistingCollector != counter {
				return err
			}
		}
	}
	return nil
}

func (d *requestData) ensureQuery() error {
	if !d.queryParsed {
		d.queryErr = d.parseQuery()
		d.queryParsed = true
	}
	return d.queryErr
}

// parseQuery runs once per enabled request. Only publish decoded candidates
// after the entire query has been accepted, including every repeated value.
func (d *requestData) parseQuery() error {
	raw := d.request.URL.RawQuery
	if raw == "" {
		return nil
	}
	if len(raw) > maxQueryBytes {
		return errQueryLimit
	}
	separators := strings.Count(raw, "&")
	if separators >= maxQueryParams {
		return errQueryLimit
	}
	if separators == 0 && !strings.Contains(raw, ";") {
		key, value, _ := strings.Cut(raw, "=")
		key, err := url.QueryUnescape(key)
		if err != nil {
			return errInvalidQuery
		}
		value, err = url.QueryUnescape(value)
		if err != nil {
			return errInvalidQuery
		}
		d.singleQuery[0] = queryEntry{key: key, value: value}
		d.queryEntries = d.singleQuery[:]
		return nil
	}
	query, err := url.ParseQuery(raw)
	if err != nil {
		return errInvalidQuery
	}
	d.queryMap = query
	d.queryEntries = make([]queryEntry, 0, separators+1)
	for _, name := range sortedQueryNames(query) {
		for _, value := range query[name] {
			d.queryEntries = append(d.queryEntries, queryEntry{key: name, value: value})
		}
	}
	return nil
}

func rejectQuery(w http.ResponseWriter, err error) {
	queryBlocks.Inc()
	status, reason := http.StatusBadRequest, "invalid_query"
	if errors.Is(err, errQueryLimit) {
		queryLimits.Inc()
		status, reason = http.StatusRequestURITooLong, "query_limit_exceeded"
	} else {
		queryErrors.Inc()
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	setSecurityEvent(w.Header(), "BLOCK", "request-query", "query_inspection", reason)
	http.Error(w, http.StatusText(status), status)
}
