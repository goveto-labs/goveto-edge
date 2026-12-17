// Package clusters registers cluster option management endpoints.
package clusters

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	authn "goveto-edge/internal/auth"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/node"
	"goveto-edge/internal/publisher"
	"goveto-edge/internal/rbac"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/query"
)

type nameRequest struct {
	Name string `json:"name"`
}

func Register(e *echo.Echo, db *client.Client, sessions *authn.SessionStore, credentialCipher *node.CredentialCipher, publishService ...*publisher.Service) {
	registerSelection(e, db, sessions)
	group := e.Group("/api/v1/clusters/:cluster_id", authn.RequireAuth, clusteraccess.Require(db))
	group.GET("/dns-lines", listDNSLines(db))
	group.GET("/groups", listGroups(db))
	group.POST("/groups", createGroup(db), clusteraccess.RequirePermission(db, rbac.PermissionNodeManage))
	group.GET("/regions", listRegions(db))
	group.POST("/regions", createRegion(db), clusteraccess.RequirePermission(db, rbac.PermissionNodeManage))
	group.POST("/members", addMember(db), clusteraccess.RequirePermission(db, rbac.PermissionMemberManage))
	registerMemberManagement(group, db)
	var pub *publisher.Service
	if len(publishService) > 0 {
		pub = publishService[0]
	}
	registerClusterPolicies(group, db, pub)
	registerNotificationChannels(group, db, credentialCipher)
	registerAlerts(group, db)
	registerLogpushDestinations(group, db, credentialCipher, logpushDispatcher)
	registerAlertOverview(e, db)
}

// logpushDispatcher is set by the control plane at startup so CRUD writes
// invalidate the dispatcher's destination cache immediately.
var logpushDispatcher logpushInvalidator

// ConfigureLogpushDispatcher wires the runtime dispatcher into the logpush
// management API. Call once at startup before serving traffic.
func ConfigureLogpushDispatcher(dispatcher logpushInvalidator) {
	logpushDispatcher = dispatcher
}

// @summary List DNS lines
// @description List DNS lines configured for the cluster.
// @Tags clusters
func listDNSLines(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := db.DNSLine.Query().
			Where(query.DNSLine.ClusterId.Equals(c.Param("cluster_id"))).
			OrderBy(query.DNSLine.SortOrder.Asc()).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]types.DNSLine, len(items))
		for index := range items {
			result[index] = types.NewDNSLine(&items[index])
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary List groups
// @description List node groups in the cluster.
// @Tags clusters
func listGroups(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := db.ClusterGroup.Query().
			Where(query.ClusterGroup.ClusterId.Equals(c.Param("cluster_id"))).
			OrderBy(query.ClusterGroup.Name.Asc()).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]types.ClusterGroup, len(items))
		for index := range items {
			result[index] = types.NewClusterGroup(&items[index])
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary Create group
// @description Create a node group in the cluster.
// @Tags clusters
func createGroup(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input nameRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}

		input.Name = strings.TrimSpace(input.Name)
		if input.Name == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "name is required")
		}

		item, err := db.ClusterGroup.Create().
			Set(
				query.ClusterGroup.ClusterId.Set(c.Param("cluster_id")),
				query.ClusterGroup.Name.Set(input.Name),
			).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		audit.SetResourceID(c, item.Id)
		audit.SetChange(c, nil, types.NewClusterGroup(item))
		return types.JSON(c, http.StatusCreated, types.NewClusterGroup(item))
	}
}

// @summary List regions
// @description List regions in the cluster.
// @Tags clusters
func listRegions(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := db.ClusterRegion.Query().
			Where(query.ClusterRegion.ClusterId.Equals(c.Param("cluster_id"))).
			OrderBy(query.ClusterRegion.Name.Asc()).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]types.ClusterRegion, len(items))
		for index := range items {
			result[index] = types.NewClusterRegion(&items[index])
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary Create region
// @description Create a region in the cluster.
// @Tags clusters
func createRegion(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input nameRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}

		input.Name = strings.TrimSpace(input.Name)
		if input.Name == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "name is required")
		}

		item, err := db.ClusterRegion.Create().
			Set(
				query.ClusterRegion.ClusterId.Set(c.Param("cluster_id")),
				query.ClusterRegion.Name.Set(input.Name),
			).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		audit.SetResourceID(c, item.Id)
		audit.SetChange(c, nil, types.NewClusterRegion(item))
		return types.JSON(c, http.StatusCreated, types.NewClusterRegion(item))
	}
}
