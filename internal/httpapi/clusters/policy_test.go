package clusters

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/policy"
	"goveto-edge/internal/wafdsl"
)

func TestClusterSecurityDSLRenderAndValidate(t *testing.T) {
	e := echo.New()
	e.POST("/render", renderClusterSecurityDSL())
	e.POST("/validate", validateClusterSecurityDSL())

	draft := policy.DefaultClusterWAFPolicy()
	renderBody, err := json.Marshal(clusterWAFDSLRequest{
		Scope: wafdsl.ScopePolicy,
		WAF:   draft,
	})
	if err != nil {
		t.Fatal(err)
	}
	renderReq := httptest.NewRequest(http.MethodPost, "/render", bytes.NewReader(renderBody))
	renderReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	renderRec := httptest.NewRecorder()
	e.ServeHTTP(renderRec, renderReq)
	if renderRec.Code != http.StatusOK {
		t.Fatalf("render status = %d: %s", renderRec.Code, renderRec.Body.String())
	}
	var renderResp struct {
		Data clusterWAFDSLRenderResponse `json:"data"`
	}
	if err := json.Unmarshal(renderRec.Body.Bytes(), &renderResp); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(renderResp.Data.Source, "builtin-xss") {
		t.Fatalf("rendered cluster DSL missing builtin rule set: %s", renderResp.Data.Source)
	}

	validateBody, err := json.Marshal(clusterWAFDSLRequest{
		Scope:  wafdsl.ScopePolicy,
		WAF:    draft,
		Source: renderResp.Data.Source,
	})
	if err != nil {
		t.Fatal(err)
	}
	valReq := httptest.NewRequest(http.MethodPost, "/validate", bytes.NewReader(validateBody))
	valReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	valRec := httptest.NewRecorder()
	e.ServeHTTP(valRec, valReq)
	if valRec.Code != http.StatusOK {
		t.Fatalf("validate status = %d: %s", valRec.Code, valRec.Body.String())
	}
	var valResp struct {
		Data wafdsl.Result `json:"data"`
	}
	if err := json.Unmarshal(valRec.Body.Bytes(), &valResp); err != nil {
		t.Fatal(err)
	}
	if !valResp.Data.Valid || valResp.Data.Policy == nil || len(valResp.Data.Policy.RuleSets) != 5 {
		t.Fatalf("unexpected DSL validation result: %#v", valResp.Data)
	}
}

func TestUpdateClusterPoliciesRejectsInvalidPayloadsBeforeDBAccess(t *testing.T) {
	e := echo.New()
	e.PUT("/policy/security", updateClusterSecurity(nil, nil))
	e.PUT("/policy/cache", updateClusterCache(nil, nil))

	secReq := httptest.NewRequest(http.MethodPut, "/policy/security", strings.NewReader(`{"waf":{"enabled":true,"trusted_proxy_chain":true}}`))
	secReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	secRec := httptest.NewRecorder()
	e.ServeHTTP(secRec, secReq)
	if secRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid cluster WAF status = %d, want 400: %s", secRec.Code, secRec.Body.String())
	}

	cacheReq := httptest.NewRequest(http.MethodPut, "/policy/cache", strings.NewReader(`{"rules":[{"name":"all-first","ttl":{"default_seconds":60},"conditions":{"group_operator":"OR","groups":[{"operator":"OR","rules":[{"type":"ALL"}]}]}},{"name":"after","ttl":{"default_seconds":60},"conditions":{"group_operator":"OR","groups":[{"operator":"OR","rules":[{"type":"PATH_PREFIX","values":["/a"]}]}]}}]}`))
	cacheReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	cacheRec := httptest.NewRecorder()
	e.ServeHTTP(cacheRec, cacheReq)
	if cacheRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid cluster cache rules status = %d, want 400: %s", cacheRec.Code, cacheRec.Body.String())
	}

	invalidBehaviorReq := httptest.NewRequest(http.MethodPut, "/policy/cache", strings.NewReader(`{"methods":["TRACE"],"rules":[]}`))
	invalidBehaviorReq.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	invalidBehaviorRec := httptest.NewRecorder()
	e.ServeHTTP(invalidBehaviorRec, invalidBehaviorReq)
	if invalidBehaviorRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid cluster cache method status = %d, want 400: %s", invalidBehaviorRec.Code, invalidBehaviorRec.Body.String())
	}
}
