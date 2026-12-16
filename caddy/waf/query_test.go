package waf

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"goveto-edge/internal/policy"
)

func queryRequest(raw string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.URL.RawQuery = raw
	return req
}

func TestQueryValidation(t *testing.T) {
	for _, field := range []string{"QUERY", "QUERY_VALUES", "REQUEST_TARGET"} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			rule := policy.WAFRule{ID: "query", Enabled: true, Type: policy.WAFRuleTypeMatch,
				Conditions: testConditions(policy.WAFCondition{Field: field, FieldName: "name", Operator: "EQUALS", Value: "blue sky"}),
				Action:     policy.WAFAction{Type: policy.WAFActionBlock, StatusCode: http.StatusForbidden}}
			h := provisionHandler(t, "query", singleRulePolicy(rule))
			for _, tc := range []struct {
				raw    string
				status int
			}{
				{"", 200}, {"name=", 200}, {"name=blue+sky", 403}, {"name=blue%20sky&other=ok", 403},
				{"name=blue%2520sky", 200}, {"%", 400}, {"name=%", 400}, {"name=ok&other=%", 400},
			} {
				w := httptest.NewRecorder()
				next := new(nextHandler)
				if err := h.ServeHTTP(w, queryRequest(tc.raw), next); err != nil {
					t.Fatal(err)
				}
				wantCalls := 0
				if tc.status == http.StatusOK {
					wantCalls = 1
				}
				if w.Code != tc.status || next.calls != wantCalls {
					t.Fatalf("status=%d calls=%d want status=%d", w.Code, next.calls, tc.status)
				}
				if tc.status == 400 && (w.Header().Get("X-Goveto-WAF") != "BLOCK" || w.Header().Get("X-Goveto-WAF-Match") != "invalid_query" || w.Header().Get("Cache-Control") != "private, no-store" || w.Body.String() != "Bad Request\n") {
					t.Fatal("missing or unsafe query rejection response")
				}
			}
		})
	}
}

func TestQueryValidationBeforeRuleDecisions(t *testing.T) {
	rule := policy.WAFRule{ID: "first", Enabled: true, Type: policy.WAFRuleTypeMatch,
		Conditions: testConditions(policy.WAFCondition{Field: "METHOD", Operator: "EQUALS", Value: "GET"}),
		Action:     policy.WAFAction{Type: policy.WAFActionAllow}}
	cfg := singleRulePolicy(rule)
	rule.ID = "second"
	rule.Conditions = testConditions(policy.WAFCondition{Field: "QUERY_VALUES", Operator: "EXISTS"})
	rule.Action.Type = policy.WAFActionMonitor
	cfg.RuleSets[0].Rules = append(cfg.RuleSets[0].Rules, rule)
	h := provisionHandler(t, "decisions", cfg)
	next := new(nextHandler)
	w := httptest.NewRecorder()
	if err := h.ServeHTTP(w, queryRequest("%"), next); err != nil || w.Code != 400 || next.calls != 0 {
		t.Fatalf("validation did not terminate request: %v", err)
	}
	h.WAF.Enabled = false
	if err := h.ServeHTTP(httptest.NewRecorder(), queryRequest("%"), next); err != nil || next.calls != 1 {
		t.Fatalf("disabled WAF changed behavior: %v", err)
	}
}

func TestQueryLimitsAndMetrics(t *testing.T) {
	registry := prometheus.NewRegistry()
	for range 2 {
		if err := registerQueryMetrics(registry); err != nil {
			t.Fatal(err)
		}
	}
	readCounters := func() map[string]float64 {
		t.Helper()
		metrics, err := registry.Gather()
		if err != nil || len(metrics) != 3 {
			t.Fatalf("query metrics: %v count=%d", err, len(metrics))
		}
		counts := map[string]float64{}
		for _, metric := range metrics {
			counts[metric.GetName()] = metric.Metric[0].GetCounter().GetValue()
		}
		return counts
	}
	before := readCounters()
	h := &Handler{WAF: policy.WAFPolicy{Enabled: true}}
	for _, raw := range []string{strings.Repeat("a", maxQueryBytes), strings.Repeat("&", maxQueryParams-1)} {
		d := requestData{request: queryRequest(raw)}
		if err := d.ensureQuery(); err != nil {
			t.Fatalf("query at limit rejected: %v", err)
		}
	}
	if err := h.ServeHTTP(httptest.NewRecorder(), queryRequest("%"), new(nextHandler)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{strings.Repeat("a", maxQueryBytes+1), strings.Repeat("&", maxQueryParams)} {
		w := httptest.NewRecorder()
		next := new(nextHandler)
		if err := h.ServeHTTP(w, queryRequest(raw), next); err != nil || w.Code != 414 || next.calls != 0 || w.Header().Get("X-Goveto-WAF-Match") != "query_limit_exceeded" {
			t.Fatalf("query limit not enforced: %v", err)
		}
	}
	after := readCounters()
	for name, want := range map[string]float64{
		"waf_query_parse_errors_total":   1,
		"waf_query_limit_exceeded_total": 2,
		"waf_query_parse_blocks_total":   3,
	} {
		if got := after[name] - before[name]; got != want {
			t.Fatalf("%s increased by %v, want %v", name, got, want)
		}
	}
}

func FuzzQueryValidation(f *testing.F) {
	for _, raw := range []string{"", "name=blue+sky", "name=a&name=b", "%", "name=ok&other=%"} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		d := requestData{request: queryRequest(raw)}
		err := d.ensureQuery()
		if d.ensureQuery() != err {
			t.Fatal("inconsistent cached query status")
		}
		if len(raw) > maxQueryBytes || strings.Count(raw, "&") >= maxQueryParams {
			if !errors.Is(err, errQueryLimit) {
				t.Fatal("missing query limit")
			}
			return
		}
		want, parseErr := url.ParseQuery(raw)
		if parseErr != nil {
			if !errors.Is(err, errInvalidQuery) || d.queryMap != nil || len(d.queryEntries) != 0 {
				t.Fatal("invalid query exposed candidates")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		index := 0
		for _, key := range sortedQueryNames(want) {
			if d.queryParam(key) != want.Get(key) {
				t.Fatal("named query mismatch")
			}
			for _, value := range want[key] {
				if index >= len(d.queryEntries) || d.queryEntries[index] != (queryEntry{key, value}) {
					t.Fatal("query value mismatch")
				}
				index++
			}
		}
		if index != len(d.queryEntries) {
			t.Fatal("unexpected candidates")
		}
	})
}
