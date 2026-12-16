package nodes

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/dnssync"
	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type dnsLinesRequest struct {
	DNSLineIDs []string `json:"dns_line_ids"`
}
type dnsLinesResponse struct {
	NodeID     string   `json:"node_id"`
	DNSLineIDs []string `json:"dns_line_ids"`
}
type nodeStatusResponse struct {
	ID      string           `json:"id"`
	Status  model.NodeStatus `json:"status"`
	Message string           `json:"message,omitempty"`
}
type nodeStateSnapshot struct {
	ID           string           `json:"id"`
	Status       model.NodeStatus `json:"status"`
	HeartbeatAt  *time.Time       `json:"heartbeat_at,omitempty"`
	InstallError *string          `json:"install_error,omitempty"`
}

func newNodeStateSnapshot(node *model.Node) nodeStateSnapshot {
	return nodeStateSnapshot{
		ID: node.Id, Status: node.Status, HeartbeatAt: node.HeartbeatAt, InstallError: node.InstallError,
	}
}

// @summary Update node DNS lines
// @description Replace the DNS lines assigned to a node and enqueue DNS reconciliation.
// @Tags nodes
func updateDNSLines(db *client.Client, dnsService *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		node, err := nodeInCluster(ctx, db, c.Param("cluster_id"), c.Param("node_id"))
		if err != nil {
			return err
		}
		current, err := db.NodeDNSLine.Query().Where(query.NodeDNSLine.NodeId.Equals(node.Id)).Do(ctx)
		if err != nil {
			return err
		}
		beforeIDs := make([]string, len(current))
		for index := range current {
			beforeIDs[index] = current[index].DnsLineId
		}
		sort.Strings(beforeIDs)
		var input dnsLinesRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		seen := make(map[string]struct{}, len(input.DNSLineIDs))
		for _, lineID := range input.DNSLineIDs {
			if _, exists := seen[lineID]; exists {
				return echo.NewHTTPError(http.StatusBadRequest, "duplicate DNS line")
			}
			seen[lineID] = struct{}{}
			line, findErr := storage.Optional(db.DNSLine.FindUnique(ctx, query.DNSLine.Id.Equals(lineID)))
			if findErr != nil {
				return findErr
			}
			if line == nil || line.ClusterId != node.ClusterId {
				return echo.NewHTTPError(http.StatusBadRequest, "DNS line does not belong to cluster")
			}
		}
		err = withDNSReconciliationTx(ctx, db, dnsService, node.ClusterId, func(tx *client.Client) error {
			if _, err := tx.NodeDNSLine.Delete().Where(query.NodeDNSLine.NodeId.Equals(node.Id)).DoMany(ctx); err != nil {
				return err
			}
			for _, lineID := range input.DNSLineIDs {
				if _, err := tx.NodeDNSLine.Create().Set(query.NodeDNSLine.NodeId.Set(node.Id), query.NodeDNSLine.DnsLineId.Set(lineID)).Do(ctx); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		afterIDs := append([]string(nil), input.DNSLineIDs...)
		sort.Strings(afterIDs)
		before := dnsLinesResponse{NodeID: node.Id, DNSLineIDs: beforeIDs}
		after := dnsLinesResponse{NodeID: node.Id, DNSLineIDs: afterIDs}
		audit.SetChange(c, before, after)
		return types.JSON(c, http.StatusOK, after)
	}
}

type dnsPriorityRequest struct {
	Priority int `json:"priority"`
}

type dnsPriorityResponse struct {
	NodeID   string `json:"node_id"`
	Priority int    `json:"priority"`
}

// @summary Update node DNS priority
// @description Set the node DNS scheduling priority (0 is the primary tier; higher values are backup tiers) and enqueue DNS reconciliation.
// @Tags nodes
func updateDNSPriority(db *client.Client, dnsService *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		node, err := nodeInCluster(ctx, db, c.Param("cluster_id"), c.Param("node_id"))
		if err != nil {
			return err
		}
		var input dnsPriorityRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		if input.Priority < 0 || input.Priority > 1000 {
			return echo.NewHTTPError(http.StatusBadRequest, "priority must be between 0 and 1000")
		}
		if input.Priority == node.DnsPriority {
			return types.JSON(c, http.StatusOK, dnsPriorityResponse{NodeID: node.Id, Priority: node.DnsPriority})
		}
		err = withDNSReconciliationTx(ctx, db, dnsService, node.ClusterId, func(tx *client.Client) error {
			_, err := tx.Node.Update().
				Where(query.Node.Id.Equals(node.Id)).
				Set(
					query.Node.DnsPriority.Set(input.Priority),
					query.Node.UpdatedAt.Set(time.Now()),
				).
				Do(ctx)
			return err
		})
		if err != nil {
			return err
		}
		after := dnsPriorityResponse{NodeID: node.Id, Priority: input.Priority}
		audit.SetChange(
			c,
			dnsPriorityResponse{NodeID: node.Id, Priority: node.DnsPriority},
			after,
		)
		return types.JSON(c, http.StatusOK, after)
	}
}

// @summary Enable node
// @description Re-enable a disabled node and wait for its management channel.
// @Tags nodes
func enableNode(db *client.Client, dnsService *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		node, err := nodeInCluster(ctx, db, c.Param("cluster_id"), c.Param("node_id"))
		if err != nil {
			return err
		}
		if node.Status != model.NodeStatusDISABLED {
			return echo.NewHTTPError(http.StatusConflict, "only a disabled node can be enabled")
		}
		before := newNodeStateSnapshot(node)
		err = withDNSReconciliationTx(ctx, db, dnsService, node.ClusterId, func(tx *client.Client) error {
			if _, err := tx.Node.Update().Where(query.Node.Id.Equals(node.Id)).Set(
				query.Node.Status.Set(model.NodeStatusOFFLINE),
				query.Node.HeartbeatAt.SetNull(),
				query.Node.InstallError.SetNull(),
			).Do(ctx); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		after := before
		after.Status = model.NodeStatusOFFLINE
		after.HeartbeatAt = nil
		after.InstallError = nil
		audit.SetChange(c, before, after)
		return types.JSON(c, http.StatusAccepted, nodeStatusResponse{ID: node.Id, Status: model.NodeStatusOFFLINE, Message: "waiting for the agent management channel"})
	}
}

// @summary Disable node
// @description Disable a node and remove it from DNS scheduling.
// @Tags nodes
func disableNode(db *client.Client, gateway *edgecontrol.Gateway, dnsService *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		node, err := nodeInCluster(ctx, db, c.Param("cluster_id"), c.Param("node_id"))
		if err != nil {
			return err
		}
		if node.Status == model.NodeStatusDISABLED {
			if _, err := db.RawExec(ctx, `UPDATE agent_tasks SET status = 'CANCELLED',
				cancel_requested_at=NOW(), error='node is disabled', lease_owner=NULL,
				lease_until=NULL, heartbeat_at=NULL, updated_at=NOW()
				WHERE node_id = $1 AND status IN ('PENDING', 'RUNNING')`, node.Id); err != nil {
				return err
			}
			if gateway != nil {
				gateway.Disconnect(ctx, node.Id)
			}
			state := newNodeStateSnapshot(node)
			audit.SetChange(c, state, state)
			return types.JSON(c, http.StatusOK, nodeStatusResponse{ID: node.Id, Status: node.Status})
		}
		if node.Status != model.NodeStatusONLINE && node.Status != model.NodeStatusOFFLINE && node.Status != model.NodeStatusINSTALL_FAILED {
			return echo.NewHTTPError(http.StatusConflict, "node cannot be disabled while installation is pending")
		}
		before := newNodeStateSnapshot(node)
		err = withDNSReconciliationTx(ctx, db, dnsService, node.ClusterId, func(tx *client.Client) error {
			if _, err := tx.Node.Update().Where(query.Node.Id.Equals(node.Id)).Set(query.Node.Status.Set(model.NodeStatusDISABLED)).Do(ctx); err != nil {
				return err
			}
			if _, err := tx.RawExec(ctx, `UPDATE agent_tasks SET status = 'CANCELLED',
				cancel_requested_at=NOW(), error='node was disabled', lease_owner=NULL,
				lease_until=NULL, heartbeat_at=NULL, updated_at=NOW()
				WHERE node_id = $1 AND status IN ('PENDING', 'RUNNING')`, node.Id); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			return err
		}
		if gateway != nil {
			gateway.Disconnect(ctx, node.Id)
		}
		after := before
		after.Status = model.NodeStatusDISABLED
		audit.SetChange(c, before, after)
		return types.JSON(c, http.StatusOK, nodeStatusResponse{ID: node.Id, Status: model.NodeStatusDISABLED})
	}
}

// @summary Revoke node management credential
// @description Revoke the active mTLS certificate and disconnect the management channel. Reinstallation is required to admit the node again.
// @Tags nodes
func revokeNodeCredential(db *client.Client, gateway *edgecontrol.Gateway, dnsService *dnssync.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		node, err := nodeInCluster(ctx, db, c.Param("cluster_id"), c.Param("node_id"))
		if err != nil {
			return err
		}
		before := newNodeStateSnapshot(node)
		if err := withDNSReconciliationTx(ctx, db, dnsService, node.ClusterId, func(tx *client.Client) error {
			if err := gateway.RevokeTx(ctx, tx, node.Id); err != nil {
				return err
			}
			if _, err := tx.Node.Update().Where(query.Node.Id.Equals(node.Id)).Set(
				query.Node.Status.Set(model.NodeStatusOFFLINE),
				query.Node.HeartbeatAt.SetNull(),
			).Do(ctx); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return err
		}
		gateway.Disconnect(ctx, node.Id)
		after := before
		after.Status = model.NodeStatusOFFLINE
		after.HeartbeatAt = nil
		audit.SetChange(
			c,
			map[string]any{"node": before, "credential_revoked": false},
			map[string]any{"node": after, "credential_revoked": true},
		)
		response := nodeStatusResponse{
			ID: node.Id, Status: model.NodeStatusOFFLINE, Message: "management credential revoked; reinstall the node to reconnect",
		}
		return types.JSON(c, http.StatusOK, response)
	}
}

func nodeInCluster(ctx context.Context, db *client.Client, clusterID, nodeID string) (*model.Node, error) {
	node, err := storage.Optional(db.Node.FindUnique(ctx, query.Node.Id.Equals(nodeID)))
	if err != nil {
		return nil, err
	}
	if node == nil || node.ClusterId != clusterID {
		return nil, echo.NewHTTPError(http.StatusNotFound, "node not found")
	}
	return node, nil
}

func enqueueDNSIfChanged(ctx context.Context, service *dnssync.Service, clusterID string) error {
	if service == nil {
		return nil
	}
	_, err := service.EnqueueNodeIPIfChanged(ctx, clusterID)
	return err
}

func enqueueDNSReconciliationTx(ctx context.Context, tx *client.Client, service *dnssync.Service, clusterID string) error {
	if service == nil {
		return nil
	}
	_, err := service.EnqueueLatestTx(ctx, tx, clusterID, model.DNSSyncActionUPSERT_CLUSTER)
	return err
}

func withDNSReconciliationTx(
	ctx context.Context,
	db *client.Client,
	service *dnssync.Service,
	clusterID string,
	mutate func(*client.Client) error,
) error {
	return db.Tx(ctx, func(tx *client.Client) error {
		if service != nil {
			if err := dnssync.LockClusterTx(ctx, tx, clusterID); err != nil {
				return err
			}
		}
		if err := mutate(tx); err != nil {
			return err
		}
		return enqueueDNSReconciliationTx(ctx, tx, service, clusterID)
	})
}
