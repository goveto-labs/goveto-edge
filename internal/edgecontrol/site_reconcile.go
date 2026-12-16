package edgecontrol

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
)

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

// The caller holds the node credential lock, serializing the rolling budget
// across reconnects and gateway replicas. Outstanding tombstones continue to
// consume the budget until they finish, even if the agent stops acknowledging.
const maxOrphanTasksPerMinute = 32

const reconcileSiteVersionsSQL = `WITH reported AS (
	SELECT key AS site_id, (value::bigint + 1) AS version
	FROM jsonb_each_text($1::jsonb)
), missing AS (
	SELECT r.* FROM reported r
	WHERE NOT EXISTS (SELECT 1 FROM sites s WHERE s.id=r.site_id AND s.cluster_id=$2)
	AND NOT EXISTS (
		SELECT 1 FROM agent_tasks t WHERE t.node_id=$3 AND t.kind=$4
		AND t.status IN ('PENDING','RUNNING','SUCCEEDED')
		AND t.payload->>'site_id'=r.site_id AND t.payload->>'disabled'='true'
		AND (t.payload->>'version')::numeric >= r.version
	)
	ORDER BY r.site_id
	LIMIT (SELECT GREATEST(0, $5::bigint - count(*)) FROM agent_tasks
		WHERE node_id=$3 AND kind=$4 AND (updated_at > NOW() - INTERVAL '1 minute' OR status IN ('PENDING','RUNNING'))
		AND payload->>'disabled'='true')
)
INSERT INTO agent_tasks (id,node_id,kind,payload,status,idempotency_key,created_at,updated_at)
SELECT gen_random_uuid(), $3, $4,
	jsonb_build_object('site_id',site_id,'version',version,'disabled',true),
	'PENDING', ($3::uuid)::text || ':site-tombstone:' || site_id || ':' || version::text, NOW(), NOW()
FROM missing
ON CONFLICT (idempotency_key) DO UPDATE SET status='PENDING',attempts=0,
	next_attempt_at=NOW(),lease_owner=NULL,lease_until=NULL,heartbeat_at=NULL,
	cancel_requested_at=NULL,result_json=NULL,error=NULL,updated_at=NOW()
WHERE agent_tasks.status IN ('FAILED','DEAD_LETTER','CANCELLED')`

func reconcileSiteVersions(ctx context.Context, tx *client.Client, nodeID, clusterID string, reported edgeprotocol.SiteVersions) (bool, error) {
	if len(reported) == 0 {
		return false, nil
	}
	data, err := json.Marshal(reported)
	if err != nil {
		return false, err
	}
	count, err := tx.RawExec(ctx, reconcileSiteVersionsSQL, data, clusterID, nodeID, edgeprotocol.TaskApplySiteConfig, maxOrphanTasksPerMinute)
	return count > 0, err
}
