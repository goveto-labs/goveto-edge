package clusters

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/policy"
	"goveto-edge/internal/publisher"
	"goveto-edge/internal/rbac"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/query"
	"goveto-edge/internal/wafdsl"
)

type clusterSecurityResponse struct {
	WAF          policy.WAFPolicy `json:"waf"`
	PublishError string           `json:"publish_error,omitempty"`
}

type clusterCacheResponse struct {
	policy.ClusterCachePolicy
	PublishError string `json:"publish_error,omitempty"`
}

type clusterWAFDSLRequest struct {
	Scope  wafdsl.Scope     `json:"scope"`
	Target wafdsl.Target    `json:"target"`
	WAF    policy.WAFPolicy `json:"waf"`
	Source string           `json:"source,omitempty"`
}

type clusterWAFDSLRenderResponse struct {
	Source string `json:"source"`
}

func registerClusterPolicies(group *echo.Group, db *client.Client, publishService *publisher.Service) {
	manage := clusteraccess.RequirePermission(db, rbac.PermissionClusterPolicyManage)

	group.GET("/policy/security", getClusterSecurity(db))
	group.PUT("/policy/security", updateClusterSecurity(db, publishService), manage)
	group.POST("/policy/security/dsl/render", renderClusterSecurityDSL())
	group.POST("/policy/security/dsl/validate", validateClusterSecurityDSL())

	group.GET("/policy/cache", getClusterCache(db))
	group.PUT("/policy/cache", updateClusterCache(db, publishService), manage)
}

// @summary Render cluster WAF DSL
// @description Render a cluster WAF policy, rule set, rule, or condition group as canonical WAF DSL.
// @Tags clusters-policy
func renderClusterSecurityDSL() echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input clusterWAFDSLRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		source, err := wafdsl.Render(input.WAF, input.Scope, input.Target)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		return types.JSON(c, http.StatusOK, clusterWAFDSLRenderResponse{Source: source})
	}
}

// @summary Validate cluster WAF DSL
// @description Parse a WAF DSL fragment, merge it into the supplied cluster draft, and validate the complete policy.
// @Tags clusters-policy
func validateClusterSecurityDSL() echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input clusterWAFDSLRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		return types.JSON(c, http.StatusOK, wafdsl.ParseAndApply(input.WAF, input.Scope, input.Target, input.Source))
	}
}

// @summary Get cluster security policy
// @description Get the global WAF policy and ordered rule sets inherited by all sites in the cluster.
// @Tags clusters-policy
func getClusterSecurity(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		waf, _, err := loadClusterPolicyState(c.Request().Context(), db, c.Param("cluster_id"))
		if err != nil {
			return err
		}
		if err = waf.NormalizeAndValidatePublic(); err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, clusterSecurityResponse{WAF: waf})
	}
}

// @summary Update cluster security policy
// @description Update the cluster-wide WAF policy and enqueue republish for cluster sites.
// @Tags clusters-policy
func updateClusterSecurity(db *client.Client, publishService *publisher.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input clusterSecurityResponse
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		if err := input.WAF.NormalizeAndValidatePublic(); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid WAF policy: "+err.Error())
		}
		wafJSON, err := json.Marshal(input.WAF)
		if err != nil {
			return err
		}

		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		beforeWAF, _, err := loadClusterPolicyState(ctx, db, clusterID)
		if err != nil {
			return err
		}
		before := clusterSecurityResponse{WAF: beforeWAF}

		if err = upsertClusterPolicyWAF(ctx, db, clusterID, wafJSON); err != nil {
			return err
		}

		response := clusterSecurityResponse{WAF: input.WAF}
		if publishService != nil {
			if publishErr := publishService.EnqueueCluster(ctx, clusterID); publishErr != nil {
				response.PublishError = publishErr.Error()
			}
		}
		audit.SetResourceID(c, clusterID)
		audit.SetChange(c, before, response)
		return types.JSON(c, http.StatusOK, response)
	}
}

// @summary Get cluster cache rules
// @description Get the global ordered cache rules inherited by all sites in the cluster.
// @Tags clusters-policy
func getClusterCache(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		_, cache, err := loadClusterPolicyState(c.Request().Context(), db, c.Param("cluster_id"))
		if err != nil {
			return err
		}
		if err = cache.NormalizeAndValidate(); err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, clusterCacheResponse{ClusterCachePolicy: cache})
	}
}

// @summary Update cluster cache policy
// @description Update the cluster-wide cache defaults and global ordered cache rules and enqueue republish for cluster sites.
// @Tags clusters-policy
func updateClusterCache(db *client.Client, publishService *publisher.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		input := policy.DefaultClusterCachePolicy()
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		if err := input.NormalizeAndValidate(); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		cacheJSON, err := json.Marshal(input)
		if err != nil {
			return err
		}

		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		_, beforeCache, err := loadClusterPolicyState(ctx, db, clusterID)
		if err != nil {
			return err
		}
		before := clusterCacheResponse{ClusterCachePolicy: beforeCache}

		if err = upsertClusterPolicyCache(ctx, db, clusterID, cacheJSON); err != nil {
			return err
		}

		response := clusterCacheResponse{ClusterCachePolicy: input}
		if publishService != nil {
			if publishErr := publishService.EnqueueCluster(ctx, clusterID); publishErr != nil {
				response.PublishError = publishErr.Error()
			}
		}
		audit.SetResourceID(c, clusterID)
		audit.SetChange(c, before, response)
		return types.JSON(c, http.StatusOK, response)
	}
}

func loadClusterPolicyState(ctx context.Context, db *client.Client, clusterID string) (policy.WAFPolicy, policy.ClusterCachePolicy, error) {
	waf := policy.DefaultClusterWAFPolicy()
	cache := policy.DefaultClusterCachePolicy()
	stored, err := storage.Optional(db.ClusterPolicy.FindUnique(ctx, query.ClusterPolicy.ClusterId.Equals(clusterID)))
	if err != nil || stored == nil {
		return waf, cache, err
	}
	if !isEmptyPolicyJSON(stored.WafJson) {
		waf = policy.WAFPolicy{}
		if err = json.Unmarshal(stored.WafJson, &waf); err != nil {
			return waf, cache, err
		}
	}
	if !isEmptyPolicyJSON(stored.CacheJson) {
		cache = policy.DefaultClusterCachePolicy()
		if err = json.Unmarshal(stored.CacheJson, &cache); err != nil {
			return waf, cache, err
		}
	}
	return waf, cache, nil
}

func upsertClusterPolicyWAF(ctx context.Context, db *client.Client, clusterID string, wafJSON json.RawMessage) error {
	return db.Tx(ctx, func(tx *client.Client) error {
		existing, err := storage.Optional(tx.ClusterPolicy.FindUnique(ctx, query.ClusterPolicy.ClusterId.Equals(clusterID)))
		if err != nil {
			return err
		}
		if existing != nil {
			_, updateErr := tx.ClusterPolicy.Update().
				Where(query.ClusterPolicy.ClusterId.Equals(clusterID)).
				Set(query.ClusterPolicy.WafJson.Set(wafJSON)).
				Do(ctx)
			return updateErr
		}
		defaultCache, _, err := policy.DefaultClusterPolicyJSON()
		if err != nil {
			return err
		}
		_, createErr := tx.ClusterPolicy.Create().
			Set(
				query.ClusterPolicy.ClusterId.Set(clusterID),
				query.ClusterPolicy.CacheJson.Set(defaultCache),
				query.ClusterPolicy.WafJson.Set(wafJSON),
			).
			Do(ctx)
		return createErr
	})
}

func upsertClusterPolicyCache(ctx context.Context, db *client.Client, clusterID string, cacheJSON json.RawMessage) error {
	return db.Tx(ctx, func(tx *client.Client) error {
		existing, err := storage.Optional(tx.ClusterPolicy.FindUnique(ctx, query.ClusterPolicy.ClusterId.Equals(clusterID)))
		if err != nil {
			return err
		}
		if existing != nil {
			_, updateErr := tx.ClusterPolicy.Update().
				Where(query.ClusterPolicy.ClusterId.Equals(clusterID)).
				Set(query.ClusterPolicy.CacheJson.Set(cacheJSON)).
				Do(ctx)
			return updateErr
		}
		_, defaultWAF, err := policy.DefaultClusterPolicyJSON()
		if err != nil {
			return err
		}
		_, createErr := tx.ClusterPolicy.Create().
			Set(
				query.ClusterPolicy.ClusterId.Set(clusterID),
				query.ClusterPolicy.CacheJson.Set(cacheJSON),
				query.ClusterPolicy.WafJson.Set(defaultWAF),
			).
			Do(ctx)
		return createErr
	})
}

func isEmptyPolicyJSON(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "{}" || trimmed == "null"
}
