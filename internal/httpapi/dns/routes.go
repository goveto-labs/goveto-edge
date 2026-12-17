// Package dns exposes cluster DNS management endpoints.
package dns

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"

	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/httpsecurity"

	"golang.org/x/net/idna"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/auth"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/dnsprovider"
	"goveto-edge/internal/dnssync"
	"goveto-edge/internal/node"
	"goveto-edge/internal/rbac"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type configRequest struct {
	PrimaryHostname string                `json:"primary_hostname"`
	Provider        model.DNSProviderType `json:"provider"`
	Zone            string                `json:"zone"`
	ZoneID          string                `json:"zone_id"`
	Credentials     map[string]string     `json:"credentials"`
	DefaultTTL      int                   `json:"default_ttl"`
	Proxied         bool                  `json:"proxied"`
	Placement       model.DNSPlacement    `json:"placement"`
	Enabled         *bool                 `json:"enabled"`
}

type lineRequest struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	ProviderCode string `json:"provider_code"`
}

type discoveryRequest struct {
	Provider    model.DNSProviderType `json:"provider"`
	Zone        string                `json:"zone"`
	ZoneID      string                `json:"zone_id"`
	Credentials map[string]string     `json:"credentials"`
	// Optional saved zone id whose credentials should be reused.
	ConfigID string `json:"config_id"`
}

type zoneRequest struct {
	Provider    model.DNSProviderType `json:"provider"`
	Zone        string                `json:"zone"`
	ZoneID      string                `json:"zone_id"`
	Credentials map[string]string     `json:"credentials"`
	Enabled     *bool                 `json:"enabled"`
}

type countRow struct {
	Count int `db:"count"`
}

func Register(
	e *echo.Echo,
	db *client.Client,
	cipher *node.CredentialCipher,
	service *dnssync.Service,
) {
	group := e.Group(
		"/api/v1/clusters/:cluster_id/dns",
		auth.RequireAuth,
	)
	read := clusteraccess.RequirePermission(db, rbac.PermissionClusterRead)
	credentials := clusteraccess.RequirePermission(db, rbac.PermissionCredentialManage)
	nodeManage := clusteraccess.RequirePermission(db, rbac.PermissionNodeManage)
	group.GET("", getConfig(db), read)
	group.PUT("", updateConfig(db, cipher, service), credentials)
	group.DELETE("", deleteConfig(db, service), credentials)
	group.POST("/refresh", refreshConfig(db, cipher), credentials)
	group.GET("/zones", listZones(db), read)
	group.POST("/zones", createZone(db, cipher), credentials)
	group.PUT("/zones/:zone_config_id", updateZone(db, cipher), credentials)
	group.DELETE("/zones/:zone_config_id", deleteZone(db), credentials)
	group.GET("/records", listRecords(db), read)
	group.GET("/jobs", listJobs(db), read)
	group.POST("/sync", syncNow(db, service), credentials)
	group.POST("/rollback", rollbackDNS(db, service), credentials)
	group.POST("/discovery/domains", discoverDomains(db, cipher), credentials)
	group.POST("/lines", createLine(db), nodeManage)
	group.DELETE("/lines/:line_id", deleteLine(db), nodeManage)
}

func providerFailure(c *echo.Context, provider model.DNSProviderType, operation string, err error) error {
	if provider == model.DNSProviderTypeALIYUN {
		slog.Warn(operation, "provider", provider, "request_id", c.Request().Header.Get(httpsecurity.RequestIDHeader), "error", err)
	}
	message := operation + ": " + err.Error()
	if provider == model.DNSProviderTypeALIYUN && dnsprovider.IsInvalidCredentials(err) {
		return types.Error(http.StatusUnprocessableEntity, "dns_credentials_rejected", message)
	}
	return echo.NewHTTPError(http.StatusBadGateway, message)
}

// @summary Discover provider domains
// @description Validate DNS provider credentials and return domains available to the account.
// @Tags dns
func discoverDomains(db *client.Client, cipher *node.CredentialCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input discoveryRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		raw, err := discoveryCredentials(c, db, cipher, input)
		if err != nil {
			return err
		}
		result, err := dnsprovider.Probe(c.Request().Context(), input.Provider, raw, nil)
		if err != nil {
			return providerFailure(c, input.Provider, "failed to list provider domains", err)
		}
		return types.JSON(c, http.StatusOK, result.Zones)
	}
}

func discoveryCredentials(
	c *echo.Context,
	db *client.Client,
	cipher *node.CredentialCipher,
	input discoveryRequest,
) ([]byte, error) {
	if _, err := dnsprovider.DescriptorFor(input.Provider); err != nil {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
	}
	if len(input.Credentials) > 0 {
		raw, err := json.Marshal(input.Credentials)
		if err != nil {
			return nil, err
		}
		return raw, nil
	}
	ctx := c.Request().Context()
	clusterID := c.Param("cluster_id")
	var config *model.DNSProviderConfig
	var err error
	if strings.TrimSpace(input.ConfigID) != "" {
		config, err = ownedZoneConfig(ctx, db, clusterID, strings.TrimSpace(input.ConfigID))
	} else {
		config, err = dnssync.EndpointConfig(ctx, db, clusterID)
	}
	if err != nil {
		return nil, err
	}
	if config == nil || config.Provider != input.Provider || config.CredentialsEncrypted == "" {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "DNS provider credentials are required")
	}
	plain, err := cipher.Decrypt(config.CredentialsEncrypted)
	if err != nil {
		return nil, err
	}
	return []byte(plain), nil
}

func loadDNSConfig(ctx context.Context, db *client.Client, clusterID string) (types.DNSConfig, error) {
	var empty types.DNSConfig
	cluster, err := storage.Optional(db.Cluster.FindUnique(ctx, query.Cluster.Id.Equals(clusterID)))
	if err != nil {
		return empty, err
	}
	if cluster == nil {
		return empty, echo.NewHTTPError(http.StatusNotFound, "cluster not found")
	}
	zones, err := db.DNSProviderConfig.Query().
		Where(query.DNSProviderConfig.ClusterId.Equals(clusterID)).
		OrderBy(query.DNSProviderConfig.Kind.Asc()).
		OrderBy(query.DNSProviderConfig.Zone.Asc()).
		Do(ctx)
	if err != nil {
		return empty, err
	}
	var endpoint *model.DNSProviderConfig
	for index := range zones {
		if zones[index].Kind == model.DNSProviderKindENDPOINT {
			endpoint = &zones[index]
			break
		}
	}
	return types.NewDNSConfig(cluster.PrimaryHostname, endpoint, zones), nil
}

func ownedZoneConfig(ctx context.Context, db *client.Client, clusterID, configID string) (*model.DNSProviderConfig, error) {
	config, err := storage.Optional(db.DNSProviderConfig.FindUnique(ctx, query.DNSProviderConfig.Id.Equals(configID)))
	if err != nil {
		return nil, err
	}
	if config == nil || config.ClusterId != clusterID {
		return nil, echo.NewHTTPError(http.StatusNotFound, "DNS zone not found")
	}
	return config, nil
}

// @summary Get DNS config
// @description Return cluster primary hostname, endpoint provider, and all DNS zones.
// @Tags dns
func getConfig(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		response, err := loadDNSConfig(c.Request().Context(), db, c.Param("cluster_id"))
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, response)
	}
}

// @summary Update DNS config
// @description Configure or update managed DNS provider settings and enqueue reconciliation.
// @Tags dns
func updateConfig(
	db *client.Client,
	cipher *node.CredentialCipher,
	service *dnssync.Service,
) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input configRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		host, err := hostname(input.PrimaryHostname)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		zone, err := hostname(input.Zone)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid DNS zone")
		}
		if host != zone && !strings.HasSuffix(host, "."+zone) {
			return echo.NewHTTPError(http.StatusBadRequest, "primary_hostname must belong to zone")
		}
		descriptor, err := dnsprovider.DescriptorFor(input.Provider)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
		}
		zoneID := strings.TrimSpace(input.ZoneID)
		if descriptor.RequiresZoneID && zoneID == "" {
			return echo.NewHTTPError(http.StatusBadRequest, descriptor.Name+" zone_id is required")
		}
		if input.DefaultTTL == 0 {
			input.DefaultTTL = 300
		}
		if input.Placement == "" {
			input.Placement = model.DNSPlacementALL
		}
		if input.Placement != model.DNSPlacementALL && input.Placement != model.DNSPlacementPRIMARY_BACKUP {
			return echo.NewHTTPError(http.StatusBadRequest, "placement must be ALL or PRIMARY_BACKUP")
		}
		if input.DefaultTTL < 60 || input.DefaultTTL > 86400 {
			return echo.NewHTTPError(
				http.StatusBadRequest,
				"default_ttl must be between 60 and 86400",
			)
		}

		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		before, err := loadDNSConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		credentialsProvided := len(input.Credentials) > 0
		encryptedInput := ""
		var credentialsRaw []byte
		if credentialsProvided {
			raw, encryptErr := encodeProviderCredentials(input.Provider, input.Credentials)
			if encryptErr != nil {
				return encryptErr
			}
			credentialsRaw = raw
			encryptedInput, err = cipher.Encrypt(string(raw))
			if err != nil {
				return err
			}
		} else {
			existing, findErr := dnssync.EndpointConfig(ctx, db, clusterID)
			if findErr != nil {
				return findErr
			}
			if existing == nil || existing.Provider != input.Provider || existing.CredentialsEncrypted == "" {
				return echo.NewHTTPError(http.StatusBadRequest, "DNS provider credentials are required")
			}
			plain, decryptErr := cipher.Decrypt(existing.CredentialsEncrypted)
			if decryptErr != nil {
				return decryptErr
			}
			credentialsRaw = []byte(plain)
		}

		providerLines, err := dnsprovider.ListLines(
			ctx,
			input.Provider,
			zone,
			zoneID,
			credentialsRaw,
			nil,
		)
		if err != nil {
			return providerFailure(c, input.Provider, "failed to list provider DNS lines", err)
		}

		enabled := true
		if input.Enabled != nil {
			enabled = *input.Enabled
		}
		err = db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			cluster, findClusterErr := storage.Optional(tx.Cluster.FindUnique(
				ctx,
				query.Cluster.Id.Equals(clusterID),
			))
			if findClusterErr != nil {
				return findClusterErr
			}
			if cluster == nil {
				return echo.NewHTTPError(http.StatusNotFound, "cluster not found")
			}

			collision, queryErr := client.Raw[countRow](
				ctx,
				tx,
				`SELECT COUNT(*) AS count
				 FROM site_domains d
				 JOIN sites s ON s.id=d.site_id
				 WHERE s.cluster_id=$1 AND d.hostname=$2`,
				clusterID,
				host,
			)
			if queryErr != nil {
				return queryErr
			}
			if len(collision) > 0 && collision[0].Count > 0 {
				return echo.NewHTTPError(
					http.StatusBadRequest,
					"cluster primary hostname cannot also be a site domain",
				)
			}

			existing, findErr := dnssync.EndpointConfig(ctx, tx, clusterID)
			if findErr != nil {
				return findErr
			}
			providerChanged := existing != nil && existing.Provider != input.Provider
			if existing != nil &&
				(existing.Provider != input.Provider ||
					existing.Zone != zone ||
					value(existing.ZoneId) != zoneID) {
				count, countErr := tx.DNSManagedRecord.Query().
					Where(query.DNSManagedRecord.ClusterId.Equals(clusterID)).
					Count(ctx)
				if countErr != nil {
					return countErr
				}
				if count > 0 {
					return echo.NewHTTPError(
						http.StatusConflict,
						"disable DNS and wait for record cleanup before changing provider or zone",
					)
				}
			}
			// Endpoint zone name cannot collide with an existing ACME zone.
			if existing == nil || existing.Zone != zone {
				conflict, conflictErr := storage.Optional(tx.DNSProviderConfig.FindFirst(ctx,
					query.DNSProviderConfig.ClusterId.Equals(clusterID),
					query.DNSProviderConfig.Zone.Equals(zone),
					query.DNSProviderConfig.Kind.Equals(model.DNSProviderKindACME),
				))
				if conflictErr != nil {
					return conflictErr
				}
				if conflict != nil {
					return echo.NewHTTPError(http.StatusConflict, "zone is already configured as an ACME DNS zone")
				}
			}

			encrypted := encryptedInput
			if encrypted == "" && existing != nil {
				encrypted = existing.CredentialsEncrypted
			}
			if encrypted == "" || (providerChanged && !credentialsProvided) {
				return echo.NewHTTPError(
					http.StatusBadRequest,
					"DNS provider credentials are required",
				)
			}

			now := time.Now()
			if _, updateErr := tx.Cluster.Update().
				Where(query.Cluster.Id.Equals(clusterID)).
				Set(
					query.Cluster.PrimaryHostname.Set(host),
					query.Cluster.UpdatedAt.Set(now),
				).
				Do(ctx); updateErr != nil {
				return updateErr
			}

			sets := []query.DNSProviderConfigSetClause{
				query.DNSProviderConfig.Kind.Set(model.DNSProviderKindENDPOINT),
				query.DNSProviderConfig.Provider.Set(input.Provider),
				query.DNSProviderConfig.Zone.Set(zone),
				query.DNSProviderConfig.CredentialsEncrypted.Set(encrypted),
				query.DNSProviderConfig.DefaultTtl.Set(input.DefaultTTL),
				query.DNSProviderConfig.Proxied.Set(
					descriptor.Capabilities.Proxied && input.Proxied,
				),
				query.DNSProviderConfig.Placement.Set(input.Placement),
				query.DNSProviderConfig.Enabled.Set(enabled),
				query.DNSProviderConfig.UpdatedAt.Set(now),
			}
			if zoneID != "" {
				sets = append(sets, query.DNSProviderConfig.ZoneId.Set(zoneID))
			} else {
				sets = append(sets, query.DNSProviderConfig.ZoneId.SetNull())
			}
			if existing != nil {
				if _, updateErr := tx.DNSProviderConfig.Update().
					Where(query.DNSProviderConfig.Id.Equals(existing.Id)).
					Set(sets...).
					Do(ctx); updateErr != nil {
					return updateErr
				}
			} else {
				sets = append(sets,
					query.DNSProviderConfig.Id.Set(uuid.NewString()),
					query.DNSProviderConfig.ClusterId.Set(clusterID),
				)
				if _, createErr := tx.DNSProviderConfig.Create().Set(sets...).Do(ctx); createErr != nil {
					return createErr
				}
			}
			if storeErr := storeProviderLines(ctx, tx, clusterID, providerLines, now); storeErr != nil {
				return storeErr
			}
			_, enqueueErr := service.EnqueueLatestTx(ctx, tx, clusterID, configSyncAction(enabled))
			return enqueueErr
		})
		if err != nil {
			return err
		}
		response, findErr := loadDNSConfig(ctx, db, clusterID)
		if findErr != nil {
			return findErr
		}
		audit.SetChange(c, before, response)
		return types.JSON(c, http.StatusOK, response)
	}
}

// @summary Delete DNS config
// @description Delete provider-managed records and remove the cluster DNS configuration.
// @Tags dns
func deleteConfig(db *client.Client, service *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		before, err := loadDNSConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		if err := service.DeleteConfiguration(ctx, clusterID); err != nil {
			if errors.Is(err, dnssync.ErrDNSNotConfigured) {
				return echo.NewHTTPError(http.StatusNotFound, err.Error())
			}
			return err
		}
		audit.SetChange(c, before, nil)
		return types.JSON(c, http.StatusOK, nil)
	}
}

// @summary Refresh DNS domain
// @description Re-fetch the configured domain and all provider DNS lines without creating a sync job.
// @Tags dns
func refreshConfig(db *client.Client, cipher *node.CredentialCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		before, err := loadDNSConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		config, err := dnssync.EndpointConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		if config == nil {
			return echo.NewHTTPError(http.StatusNotFound, "DNS provider is not configured")
		}
		descriptor, err := dnsprovider.DescriptorFor(config.Provider)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadGateway, err.Error())
		}
		plain, err := cipher.Decrypt(config.CredentialsEncrypted)
		if err != nil {
			return err
		}
		raw := []byte(plain)
		result, err := dnsprovider.Probe(ctx, config.Provider, raw, nil)
		if err != nil {
			return providerFailure(c, config.Provider, "failed to list provider domains", err)
		}
		domains := result.Zones
		var domain *dnsprovider.Domain
		for index := range domains {
			if strings.EqualFold(domains[index].Name, config.Zone) {
				domain = &domains[index]
				break
			}
		}
		if domain == nil {
			return echo.NewHTTPError(http.StatusNotFound, "configured domain is no longer available from the provider")
		}
		zoneID := value(config.ZoneId)
		if descriptor.RequiresZoneID {
			zoneID = domain.ID
		}
		providerLines, err := dnsprovider.ListLines(
			ctx,
			config.Provider,
			config.Zone,
			zoneID,
			raw,
			nil,
		)
		if err != nil {
			return providerFailure(c, config.Provider, "failed to list provider DNS lines", err)
		}
		err = db.Tx(ctx, func(tx *client.Client) error {
			if err := dnssync.LockClusterTx(ctx, tx, clusterID); err != nil {
				return err
			}
			now := time.Now()
			if err := storeProviderLines(ctx, tx, clusterID, providerLines, now); err != nil {
				return err
			}
			if descriptor.RequiresZoneID && zoneID != value(config.ZoneId) {
				_, err = tx.DNSProviderConfig.Update().
					Where(query.DNSProviderConfig.Id.Equals(config.Id)).
					Set(
						query.DNSProviderConfig.ZoneId.Set(zoneID),
						query.DNSProviderConfig.UpdatedAt.Set(now),
					).
					Do(ctx)
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		response, err := loadDNSConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		audit.SetChange(c, before, response)
		return types.JSON(c, http.StatusOK, response)
	}
}

// @summary Roll back DNS changes
// @description Restore the DNS record set from the snapshot before the latest one by enqueuing a rollback job.
// @Tags dns
func rollbackDNS(db *client.Client, service *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		cluster, err := storage.Optional(db.Cluster.FindUnique(ctx, query.Cluster.Id.Equals(clusterID)))
		if err != nil {
			return err
		}
		if cluster == nil {
			return echo.NewHTTPError(http.StatusNotFound, "cluster not found")
		}
		config, err := dnssync.EndpointConfig(ctx, db, clusterID)
		if err != nil {
			return err
		}
		if config == nil {
			return echo.NewHTTPError(http.StatusNotFound, "DNS provider is not configured")
		}
		available, err := service.RollbackAvailable(ctx, clusterID)
		if err != nil {
			return err
		}
		if !available {
			return echo.NewHTTPError(http.StatusConflict, "no earlier DNS snapshot to roll back to")
		}
		job, err := service.Enqueue(ctx, clusterID, nil, model.DNSSyncActionROLLBACK_CLUSTER)
		if err != nil {
			return err
		}
		if job == nil {
			return echo.NewHTTPError(http.StatusNotFound, "DNS provider is not configured")
		}
		response := types.NewDNSJob(job)
		audit.SetChange(c, nil, map[string]any{"rollback_job_id": job.Id})
		return types.JSON(c, http.StatusAccepted, response)
	}
}

// @summary List DNS records
// @description List managed DNS records for the cluster.
// @Tags dns
func listRecords(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := db.DNSManagedRecord.Query().
			Where(query.DNSManagedRecord.ClusterId.Equals(c.Param("cluster_id"))).
			OrderBy(query.DNSManagedRecord.Hostname.Asc()).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]types.DNSRecord, len(items))
		for index := range items {
			result[index] = types.NewDNSRecord(&items[index])
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary List DNS sync jobs
// @description List recent DNS sync jobs for the cluster.
// @Tags dns
func listJobs(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		items, err := db.DNSSyncJob.Query().
			Where(
				query.DNSSyncJob.ClusterId.Equals(c.Param("cluster_id")),
				query.DNSSyncJob.Action.In(
					model.DNSSyncActionUPSERT_CLUSTER,
					model.DNSSyncActionDELETE_CLUSTER,
					model.DNSSyncActionROLLBACK_CLUSTER,
				),
				query.DNSSyncJob.SiteId.IsNull(),
			).
			OrderBy(query.DNSSyncJob.CreatedAt.Desc()).
			Take(100).
			Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]types.DNSJob, len(items))
		for index := range items {
			result[index] = types.NewDNSJob(&items[index])
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary Sync DNS now
// @description Compare desired node IP records with the provider and enqueue only when they differ.
// @Tags dns
func syncNow(db *client.Client, service *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		job, err := service.EnqueueNodeIPIfChanged(c.Request().Context(), c.Param("cluster_id"))
		if err != nil {
			return err
		}
		if job == nil {
			audit.SetChange(c, nil, map[string]any{"changed": false})
			return types.JSON(c, http.StatusOK, nil)
		}
		response := types.NewDNSJob(job)
		audit.SetChange(c, nil, response)
		return types.JSON(c, http.StatusAccepted, response)
	}
}

// @summary Create DNS line
// @description Create a DNS line without creating a synchronization job.
// @Tags dns
func createLine(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input lineRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		input.Name = strings.TrimSpace(input.Name)
		input.ProviderCode = strings.ToLower(strings.TrimSpace(input.ProviderCode))
		if input.Name == "" || input.ProviderCode == "" {
			return echo.NewHTTPError(
				http.StatusBadRequest,
				"name and provider_code are required",
			)
		}
		if input.ProviderCode == "default" {
			return echo.NewHTTPError(
				http.StatusBadRequest,
				"provider_code default is reserved for unassigned nodes",
			)
		}
		if !validProviderCode(input.ProviderCode) {
			return echo.NewHTTPError(
				http.StatusBadRequest,
				"provider_code may contain only lowercase letters, numbers, underscores and hyphens",
			)
		}
		if input.ID == "" {
			input.ID = uuid.NewString()
		}

		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		var item *model.DNSLine
		err := db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			existing, findErr := storage.Optional(tx.DNSLine.Query().
				Where(
					query.DNSLine.ClusterId.Equals(clusterID),
					query.DNSLine.ProviderCode.Equals(input.ProviderCode),
				).
				First(ctx))
			if findErr != nil {
				return findErr
			}
			if existing != nil {
				return echo.NewHTTPError(
					http.StatusConflict,
					"provider_code is already used by another DNS line",
				)
			}
			var createErr error
			item, createErr = tx.DNSLine.Create().
				Set(
					query.DNSLine.Id.Set(input.ID),
					query.DNSLine.ClusterId.Set(clusterID),
					query.DNSLine.Name.Set(input.Name),
					query.DNSLine.ProviderCode.Set(input.ProviderCode),
					query.DNSLine.UpdatedAt.Set(time.Now()),
				).
				Do(ctx)
			if createErr != nil {
				return createErr
			}
			return nil
		})
		if err != nil {
			return err
		}
		response := types.NewDNSLine(item)
		audit.SetResourceID(c, item.Id)
		audit.SetChange(c, nil, response)
		return types.JSON(c, http.StatusCreated, response)
	}
}

// @summary Delete DNS line
// @description Delete a DNS line without creating a synchronization job.
// @Tags dns
func deleteLine(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		var deleted *model.DNSLine
		err := db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			line, findErr := storage.Optional(tx.DNSLine.FindUnique(
				ctx,
				query.DNSLine.Id.Equals(c.Param("line_id")),
			))
			if findErr != nil {
				return findErr
			}
			if line == nil || line.ClusterId != clusterID {
				return echo.NewHTTPError(http.StatusNotFound, "DNS line not found")
			}
			links, countErr := tx.NodeDNSLine.Query().
				Where(query.NodeDNSLine.DnsLineId.Equals(line.Id)).
				Count(ctx)
			if countErr != nil {
				return countErr
			}
			if links > 0 {
				return echo.NewHTTPError(
					http.StatusConflict,
					"DNS line is still assigned to nodes",
				)
			}
			records, countErr := tx.DNSManagedRecord.Query().
				Where(query.DNSManagedRecord.DnsLineId.Equals(&line.Id)).
				Count(ctx)
			if countErr != nil {
				return countErr
			}
			if records > 0 {
				return echo.NewHTTPError(
					http.StatusConflict,
					"sync DNS after removing node assignments before deleting this line",
				)
			}
			if _, deleteErr := tx.DNSLine.Delete().
				Where(query.DNSLine.Id.Equals(line.Id)).
				Do(ctx); deleteErr != nil {
				return deleteErr
			}
			deleted = line
			return nil
		})
		if err != nil {
			return err
		}
		audit.SetChange(c, types.NewDNSLine(deleted), nil)
		return types.JSON(c, http.StatusOK, nil)
	}
}

// @summary List DNS zones
// @description List all configured DNS provider zones for the cluster.
// @Tags dns
func listZones(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		response, err := loadDNSConfig(c.Request().Context(), db, c.Param("cluster_id"))
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, response.Zones)
	}
}

// @summary Create ACME DNS zone
// @description Add an additional DNS provider zone used for ACME DNS-01 challenges.
// @Tags dns
func createZone(db *client.Client, cipher *node.CredentialCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input zoneRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		zone, err := hostname(input.Zone)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid DNS zone")
		}
		descriptor, err := dnsprovider.DescriptorFor(input.Provider)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
		}
		zoneID := strings.TrimSpace(input.ZoneID)
		if descriptor.RequiresZoneID && zoneID == "" {
			return echo.NewHTTPError(http.StatusBadRequest, descriptor.Name+" zone_id is required")
		}
		raw, err := encodeProviderCredentials(input.Provider, input.Credentials)
		if err != nil {
			return err
		}
		if err = validateZoneCredentials(c, input.Provider, zone, zoneID, raw); err != nil {
			return err
		}
		encrypted, err := cipher.Encrypt(string(raw))
		if err != nil {
			return err
		}
		enabled := true
		if input.Enabled != nil {
			enabled = *input.Enabled
		}
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		var item *model.DNSProviderConfig
		err = db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			cluster, findErr := storage.Optional(tx.Cluster.FindUnique(ctx, query.Cluster.Id.Equals(clusterID)))
			if findErr != nil {
				return findErr
			}
			if cluster == nil {
				return echo.NewHTTPError(http.StatusNotFound, "cluster not found")
			}
			existing, findErr := storage.Optional(tx.DNSProviderConfig.FindFirst(ctx,
				query.DNSProviderConfig.ClusterId.Equals(clusterID),
				query.DNSProviderConfig.Zone.Equals(zone),
			))
			if findErr != nil {
				return findErr
			}
			if existing != nil {
				return echo.NewHTTPError(http.StatusConflict, "DNS zone is already configured")
			}
			now := time.Now()
			sets := []query.DNSProviderConfigSetClause{
				query.DNSProviderConfig.Id.Set(uuid.NewString()),
				query.DNSProviderConfig.ClusterId.Set(clusterID),
				query.DNSProviderConfig.Kind.Set(model.DNSProviderKindACME),
				query.DNSProviderConfig.Provider.Set(input.Provider),
				query.DNSProviderConfig.Zone.Set(zone),
				query.DNSProviderConfig.CredentialsEncrypted.Set(encrypted),
				query.DNSProviderConfig.DefaultTtl.Set(60),
				query.DNSProviderConfig.Proxied.Set(false),
				query.DNSProviderConfig.Enabled.Set(enabled),
				query.DNSProviderConfig.UpdatedAt.Set(now),
			}
			if zoneID != "" {
				sets = append(sets, query.DNSProviderConfig.ZoneId.Set(zoneID))
			}
			var createErr error
			item, createErr = tx.DNSProviderConfig.Create().Set(sets...).Do(ctx)
			return createErr
		})
		if err != nil {
			return err
		}
		response := types.NewDNSZone(item)
		audit.SetResourceID(c, item.Id)
		audit.SetChange(c, nil, response)
		return types.JSON(c, http.StatusCreated, response)
	}
}

// @summary Update DNS zone
// @description Update credentials or enabled state for an ACME DNS zone.
// @Tags dns
func updateZone(db *client.Client, cipher *node.CredentialCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input zoneRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		config, err := ownedZoneConfig(ctx, db, clusterID, c.Param("zone_config_id"))
		if err != nil {
			return err
		}
		if config.Kind != model.DNSProviderKindACME {
			return echo.NewHTTPError(http.StatusBadRequest, "use the endpoint endpoints to manage the primary DNS zone")
		}
		before := types.NewDNSZone(config)
		provider := config.Provider
		if input.Provider != "" {
			provider = input.Provider
		}
		descriptor, err := dnsprovider.DescriptorFor(provider)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
		}
		zone := config.Zone
		if strings.TrimSpace(input.Zone) != "" {
			zone, err = hostname(input.Zone)
			if err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, "invalid DNS zone")
			}
		}
		zoneID := value(config.ZoneId)
		if strings.TrimSpace(input.ZoneID) != "" {
			zoneID = strings.TrimSpace(input.ZoneID)
		}
		if descriptor.RequiresZoneID && zoneID == "" {
			return echo.NewHTTPError(http.StatusBadRequest, descriptor.Name+" zone_id is required")
		}
		enabled := config.Enabled
		if input.Enabled != nil {
			enabled = *input.Enabled
		}
		requiresValidation := zoneUpdateRequiresValidation(
			config,
			provider,
			zone,
			zoneID,
			enabled,
			len(input.Credentials) > 0,
		)

		encrypted := config.CredentialsEncrypted
		var credentialsRaw []byte
		if len(input.Credentials) > 0 {
			raw, encodeErr := encodeProviderCredentials(provider, input.Credentials)
			if encodeErr != nil {
				return encodeErr
			}
			credentialsRaw = raw
			encrypted, err = cipher.Encrypt(string(raw))
			if err != nil {
				return err
			}
		} else {
			if provider != config.Provider {
				return echo.NewHTTPError(http.StatusBadRequest, "DNS provider credentials are required when changing provider")
			}
			if requiresValidation {
				plain, decryptErr := cipher.Decrypt(config.CredentialsEncrypted)
				if decryptErr != nil {
					return decryptErr
				}
				credentialsRaw = []byte(plain)
			}
		}
		if requiresValidation {
			if err = validateZoneCredentials(c, provider, zone, zoneID, credentialsRaw); err != nil {
				return err
			}
		}

		err = db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			if zone != config.Zone {
				conflict, conflictErr := storage.Optional(tx.DNSProviderConfig.FindFirst(ctx,
					query.DNSProviderConfig.ClusterId.Equals(clusterID),
					query.DNSProviderConfig.Zone.Equals(zone),
				))
				if conflictErr != nil {
					return conflictErr
				}
				if conflict != nil && conflict.Id != config.Id {
					return echo.NewHTTPError(http.StatusConflict, "DNS zone is already configured")
				}
			}
			now := time.Now()
			sets := []query.DNSProviderConfigSetClause{
				query.DNSProviderConfig.Provider.Set(provider),
				query.DNSProviderConfig.Zone.Set(zone),
				query.DNSProviderConfig.CredentialsEncrypted.Set(encrypted),
				query.DNSProviderConfig.Enabled.Set(enabled),
				query.DNSProviderConfig.UpdatedAt.Set(now),
			}
			if zoneID != "" {
				sets = append(sets, query.DNSProviderConfig.ZoneId.Set(zoneID))
			} else {
				sets = append(sets, query.DNSProviderConfig.ZoneId.SetNull())
			}
			_, updateErr := tx.DNSProviderConfig.Update().
				Where(query.DNSProviderConfig.Id.Equals(config.Id)).
				Set(sets...).Do(ctx)
			return updateErr
		})
		if err != nil {
			return err
		}
		updated, err := ownedZoneConfig(ctx, db, clusterID, config.Id)
		if err != nil {
			return err
		}
		response := types.NewDNSZone(updated)
		audit.SetChange(c, before, response)
		return types.JSON(c, http.StatusOK, response)
	}
}

// @summary Delete DNS zone
// @description Remove an ACME DNS zone. Endpoint zones must be deleted via DELETE /dns.
// @Tags dns
func deleteZone(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		clusterID := c.Param("cluster_id")
		config, err := ownedZoneConfig(ctx, db, clusterID, c.Param("zone_config_id"))
		if err != nil {
			return err
		}
		if config.Kind != model.DNSProviderKindACME {
			return echo.NewHTTPError(http.StatusBadRequest, "use DELETE /dns to remove the primary endpoint zone")
		}
		before := types.NewDNSZone(config)
		err = db.Tx(ctx, func(tx *client.Client) error {
			if lockErr := dnssync.LockClusterTx(ctx, tx, clusterID); lockErr != nil {
				return lockErr
			}
			_, deleteErr := tx.DNSProviderConfig.Delete().
				Where(query.DNSProviderConfig.Id.Equals(config.Id)).
				Do(ctx)
			return deleteErr
		})
		if err != nil {
			return err
		}
		audit.SetChange(c, before, nil)
		return types.JSON(c, http.StatusOK, nil)
	}
}

func configSyncAction(enabled bool) model.DNSSyncAction {
	if enabled {
		return model.DNSSyncActionUPSERT_CLUSTER
	}
	return model.DNSSyncActionDELETE_CLUSTER
}

func zoneUpdateRequiresValidation(
	config *model.DNSProviderConfig,
	provider model.DNSProviderType,
	zone string,
	zoneID string,
	enabled bool,
	credentialsProvided bool,
) bool {
	return enabled || credentialsProvided || provider != config.Provider || zone != config.Zone || zoneID != value(config.ZoneId)
}

func encodeProviderCredentials(provider model.DNSProviderType, credentials map[string]string) ([]byte, error) {
	if len(credentials) == 0 {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "DNS provider credentials are required")
	}
	descriptor, err := dnsprovider.DescriptorFor(provider)
	if err != nil || descriptor.ParseCredentials == nil {
		return nil, echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
	}
	parsed, err := descriptor.ParseCredentials(credentials)
	if err != nil {
		return nil, echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	return json.Marshal(parsed)
}

func validateZoneCredentials(c *echo.Context, provider model.DNSProviderType, zone, zoneID string, raw []byte) error {
	result, err := dnsprovider.Probe(c.Request().Context(), provider, raw, nil)
	if err != nil {
		return providerFailure(c, provider, "failed to validate DNS credentials", err)
	}
	descriptor, err := dnsprovider.DescriptorFor(provider)
	if err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, "unsupported DNS provider")
	}
	found := false
	for _, domain := range result.Zones {
		if strings.EqualFold(domain.Name, zone) {
			found = true
			if descriptor.RequiresZoneID && zoneID != "" && domain.ID != "" && domain.ID != zoneID {
				return echo.NewHTTPError(http.StatusBadRequest, descriptor.Name+" zone_id does not match the selected zone")
			}
			break
		}
	}
	if !found {
		return echo.NewHTTPError(http.StatusBadRequest, "selected zone is not available for these credentials")
	}
	// Ensure the provider client can be constructed for this zone.
	if _, err = dnsprovider.New(provider, zone, zoneID, raw, nil); err != nil {
		return echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	return nil
}

func hostname(input string) (string, error) {
	input = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(input)), ".")
	ascii, err := idna.Lookup.ToASCII(input)
	if err != nil || !validHostname(ascii) {
		return "", errors.New("invalid hostname")
	}
	return ascii, nil
}

func validHostname(host string) bool {
	if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return false
			}
		}
	}
	return true
}

func validProviderCode(code string) bool {
	if code == "" || len(code) > 64 {
		return false
	}
	for _, character := range code {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') &&
			character != '_' &&
			character != '-' {
			return false
		}
	}
	return true
}

func storeProviderLines(
	ctx context.Context,
	tx *client.Client,
	clusterID string,
	providerLines []dnsprovider.Line,
	now time.Time,
) error {
	existing, err := tx.DNSLine.Query().
		Where(query.DNSLine.ClusterId.Equals(clusterID)).
		Do(ctx)
	if err != nil {
		return err
	}
	byCode := make(map[string]*model.DNSLine, len(existing)+len(providerLines))
	names := make(map[string]string, len(existing)+len(providerLines))
	for index := range existing {
		code := strings.ToLower(strings.TrimSpace(existing[index].ProviderCode))
		byCode[code] = &existing[index]
		names[existing[index].Name] = code
	}
	items := make([]query.DNSLineCreateInput, 0, len(providerLines))
	for _, line := range providerLines {
		code := strings.ToLower(strings.TrimSpace(line.Code))
		if code == "" {
			continue
		}
		name := strings.TrimSpace(line.Name)
		if name == "" {
			name = code
		}
		if code == "default" {
			name = "默认"
		}
		if current := byCode[code]; current != nil {
			if names[current.Name] == code {
				delete(names, current.Name)
			}
			name = uniqueLineName(name, code, names)
			names[name] = code
			if current.Name != name ||
				value(current.ProviderParentCode) != line.ParentCode ||
				current.SortOrder != line.SortOrder {
				sets := []query.DNSLineSetClause{
					query.DNSLine.Name.Set(name),
					query.DNSLine.SortOrder.Set(line.SortOrder),
					query.DNSLine.UpdatedAt.Set(now),
				}
				if line.ParentCode == "" {
					sets = append(sets, query.DNSLine.ProviderParentCode.SetNull())
				} else {
					sets = append(sets, query.DNSLine.ProviderParentCode.Set(line.ParentCode))
				}
				if _, err := tx.DNSLine.Update().
					Where(query.DNSLine.Id.Equals(current.Id)).
					Set(sets...).
					Do(ctx); err != nil {
					return err
				}
			}
			continue
		}
		name = uniqueLineName(name, code, names)
		names[name] = code
		items = append(items, query.DNSLineCreateInput{
			Id:                 uuid.NewString(),
			ClusterId:          clusterID,
			Name:               name,
			ProviderCode:       &code,
			ProviderParentCode: optionalCreateString(line.ParentCode),
			SortOrder:          &line.SortOrder,
			CreatedAt:          &now,
			UpdatedAt:          &now,
		})
	}
	_, err = tx.DNSLine.BulkCreate(items).
		OnConflictDoNothing("cluster_id", "name").
		BatchSize(100).
		Do(ctx)
	return err
}

func optionalCreateString(input string) *string {
	if input == "" {
		return nil
	}
	value := input
	return &value
}

func uniqueLineName(name, code string, names map[string]string) string {
	if owner := names[name]; owner == "" || owner == code {
		return name
	}
	name += " (" + code + ")"
	for names[name] != "" && names[name] != code {
		name += "-"
	}
	return name
}

func value(input *string) string {
	if input == nil {
		return ""
	}
	return *input
}
