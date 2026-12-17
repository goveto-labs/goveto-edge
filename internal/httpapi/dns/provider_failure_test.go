package dns

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/dnsprovider"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/storage/gen/model"
)

func TestAliyunProviderFailureResponse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		status int
		code   string
	}{
		{"credentials", fmt.Errorf("DescribeDomains: %w", dnsprovider.ErrInvalidCredentials), 422, "dns_credentials_rejected"},
		{"permission", &dnsprovider.APIError{Provider: "Aliyun", Code: "Forbidden.RAM", Message: "Denied alidns:DescribeDomains"}, 502, "bad_gateway"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := echo.New()
			e.HTTPErrorHandler = types.HTTPErrorHandler
			const operation = "failed to list provider domains"
			e.POST("/", func(c *echo.Context) error {
				return providerFailure(c, model.DNSProviderTypeALIYUN, operation, tc.cause)
			})
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
			var body types.H
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.status || body.Code != tc.code || body.Msg != operation+": "+tc.cause.Error() {
				t.Fatalf("unexpected response %d %s", rec.Code, rec.Body)
			}
		})
	}
}
