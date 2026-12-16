package edgecontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/google/uuid"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
)

const rearmSiteTombstoneSQL = `UPDATE agent_tasks SET status='PENDING', attempts=0,
	next_attempt_at=NOW(), lease_owner=NULL, lease_until=NULL, heartbeat_at=NULL,
	cancel_requested_at=NULL, result_json=NULL, error=NULL, updated_at=NOW()
	WHERE idempotency_key=$1 AND status IN ('FAILED','DEAD_LETTER','CANCELLED')
	AND NOT EXISTS (SELECT 1 FROM agent_tasks t
		WHERE t.node_id=$2 AND t.kind=$3 AND t.status IN ('PENDING','RUNNING','SUCCEEDED')
		AND t.payload->>'site_id'=$4 AND COALESCE((t.payload->>'disabled')::boolean,FALSE)
		AND COALESCE((t.payload->>'version')::numeric,0) >= $5::numeric)`

const enqueueSiteTombstoneSQL = `INSERT INTO agent_tasks
	(id,node_id,kind,payload,status,idempotency_key,created_at,updated_at)
	SELECT $1,$2,$3,$4,'PENDING',$5,NOW(),NOW()
	WHERE NOT EXISTS (SELECT 1 FROM agent_tasks t
		WHERE t.node_id=$2 AND t.kind=$3 AND t.status IN ('PENDING','RUNNING','SUCCEEDED')
		AND t.payload->>'site_id'=$6 AND COALESCE((t.payload->>'disabled')::boolean,FALSE)
		AND COALESCE((t.payload->>'version')::numeric,0) >= $7::numeric)
	ON CONFLICT (idempotency_key) DO NOTHING`

const cancelPendingSiteApplyTasksSQL = `UPDATE agent_tasks SET status='CANCELLED',
	cancel_requested_at=NOW(), error='superseded by site removal from cluster',
	lease_owner=NULL, lease_until=NULL, heartbeat_at=NULL, updated_at=NOW()
	WHERE kind=$1 AND status='PENDING'
	AND payload->>'site_id'=$2
	AND node_id IN (SELECT id FROM nodes WHERE cluster_id=$3)
	AND (
		NOT COALESCE((payload->>'disabled')::boolean, FALSE)
		OR COALESCE((payload->>'version')::numeric, 0) < $4::numeric
	)`

const enqueueClusterSiteTombstonesSQL = `INSERT INTO agent_tasks
	(id,node_id,kind,payload,status,idempotency_key,created_at,updated_at)
	SELECT gen_random_uuid(), n.id, $2, $3, 'PENDING',
		n.id::text || ':site-tombstone:' || $4::text || ':' || $5::text, NOW(), NOW()
	FROM nodes n JOIN node_credentials c ON c.node_id = n.id
	WHERE n.cluster_id=$1 AND n.status <> 'DISABLED' AND c.revoked_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM agent_tasks t
		WHERE t.node_id=n.id AND t.kind=$2 AND t.status IN ('PENDING','RUNNING','SUCCEEDED')
		AND t.payload->>'site_id'=$4::text AND COALESCE((t.payload->>'disabled')::boolean,FALSE)
		AND COALESCE((t.payload->>'version')::numeric,0) >= ($5::text)::numeric)
	ON CONFLICT (idempotency_key) DO NOTHING
	RETURNING node_id::text AS node_id`

// EnqueueClusterSiteTombstonesTx cancels superseded pending site apply tasks on
// clusterID's nodes and enqueues persistent disable tombstones (without
// timeout_at so offline nodes also receive them on reconnect) inside tx.
// Callers must wake the returned node IDs via Gateway.WakeNodes after tx commits.
func EnqueueClusterSiteTombstonesTx(
	ctx context.Context,
	tx *client.Client,
	clusterID, siteID string,
	version uint64,
) ([]string, error) {
	if clusterID == "" || siteID == "" || version == 0 {
		return nil, fmt.Errorf("cluster_id, site_id, and positive version are required")
	}
	payload, err := json.Marshal(edgeprotocol.SiteConfig{SiteID: siteID, Version: version, Disabled: true})
	if err != nil {
		return nil, err
	}
	versionText := strconv.FormatUint(version, 10)
	if _, err := tx.RawExec(ctx, cancelPendingSiteApplyTasksSQL,
		edgeprotocol.TaskApplySiteConfig, siteID, clusterID, versionText); err != nil {
		return nil, err
	}
	type enqueuedNode struct {
		NodeID string `db:"node_id"`
	}
	rows, err := client.Raw[enqueuedNode](ctx, tx, enqueueClusterSiteTombstonesSQL,
		clusterID, edgeprotocol.TaskApplySiteConfig, payload, siteID, versionText)
	if err != nil {
		return nil, err
	}
	nodeIDs := make([]string, 0, len(rows))
	for _, row := range rows {
		if row.NodeID != "" {
			nodeIDs = append(nodeIDs, row.NodeID)
		}
	}
	return nodeIDs, nil
}

// WakeNodes notifies local and cross-replica gateway sessions so online agents
// claim newly queued tasks immediately instead of waiting for a heartbeat tick.
func (g *Gateway) WakeNodes(ctx context.Context, nodeIDs []string) {
	if g == nil || len(nodeIDs) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(nodeIDs))
	for _, nodeID := range nodeIDs {
		if nodeID == "" {
			continue
		}
		if _, exists := seen[nodeID]; exists {
			continue
		}
		seen[nodeID] = struct{}{}
		g.signal(ctx, "wake", nodeID)
	}
}

func (g *Gateway) reconcileSiteVersions(
	ctx context.Context,
	nodeID, clusterID string,
	reported map[string]uint64,
) error {
	if len(reported) == 0 {
		return nil
	}
	type desiredSite struct {
		ID string `db:"id"`
	}
	rows, err := client.Raw[desiredSite](ctx, g.db, `SELECT id FROM sites WHERE cluster_id=$1`, clusterID)
	if err != nil {
		return err
	}
	desired := make(map[string]struct{}, len(rows))
	for _, site := range rows {
		desired[site.ID] = struct{}{}
	}
	for siteID, version := range reported {
		if _, exists := desired[siteID]; exists {
			continue
		}
		if version == math.MaxUint64 {
			return fmt.Errorf("orphan site %s has exhausted its version", siteID)
		}
		if err := g.ensureSiteTombstone(ctx, nodeID, siteID, version); err != nil {
			return fmt.Errorf("disable orphan site %s: %w", siteID, err)
		}
	}
	return nil
}

func (g *Gateway) ensureSiteTombstone(ctx context.Context, nodeID, siteID string, reportedVersion uint64) error {
	version := reportedVersion + 1
	versionText := strconv.FormatUint(version, 10)
	idempotencyKey := fmt.Sprintf("%s:site-tombstone:%s:%d", nodeID, siteID, version)
	rearmed, err := g.db.RawExec(ctx, rearmSiteTombstoneSQL,
		idempotencyKey, nodeID, edgeprotocol.TaskApplySiteConfig, siteID, versionText)
	if err != nil {
		return err
	}
	if rearmed > 0 {
		g.signal(ctx, "wake", nodeID)
		return nil
	}
	payload, err := json.Marshal(edgeprotocol.SiteConfig{SiteID: siteID, Version: version, Disabled: true})
	if err != nil {
		return err
	}
	inserted, err := g.db.RawExec(ctx, enqueueSiteTombstoneSQL,
		uuid.NewString(), nodeID, edgeprotocol.TaskApplySiteConfig, payload, idempotencyKey,
		siteID, versionText)
	if err != nil {
		return err
	}
	if inserted > 0 {
		g.signal(ctx, "wake", nodeID)
	}
	return nil
}
