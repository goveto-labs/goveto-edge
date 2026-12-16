package publisher

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/storage/gen/client"
)

var errSiteRemovedFromCluster = errors.New("site was deleted or transferred out of cluster")

type nodeWaker interface {
	WakeNodes(context.Context, []string)
}

// ClusterRemoval records the tombstone version and nodes queued when a site is
// deleted or transferred away from a cluster.
type ClusterRemoval struct {
	Version uint64
	NodeIDs []string
}

const maxSiteVersionSQL = `SELECT GREATEST(
	($2::text)::numeric,
	COALESCE((SELECT MAX(version)::numeric FROM config_versions WHERE site_id = $1), 0),
	COALESCE((SELECT MAX(version)::numeric FROM publish_jobs WHERE site_id = $1), 0),
	COALESCE((SELECT MAX(version)::numeric FROM node_site_config_versions WHERE site_id = $1), 0),
	COALESCE((
		SELECT MAX((payload->>'version')::numeric)
		FROM agent_tasks
		WHERE kind = $3
		  AND payload->>'site_id' = $1
		  AND (payload->>'version') ~ '^[0-9]+$'
	), 0)
)::text AS max_version`

const cancelPendingPublishJobsSQL = `UPDATE publish_jobs SET status='CANCELLED',
	cancel_requested_at=NOW(), error=$2, lease_owner=NULL, lease_until=NULL,
	heartbeat_at=NULL, updated_at=NOW()
	WHERE site_id=$1 AND status='PENDING'`

const failDraftConfigVersionsSQL = `UPDATE config_versions SET status='FAILED'
	WHERE site_id=$1 AND status='DRAFT'`

// LockSiteTx acquires the per-site transactional advisory lock shared by
// publish version allocation, rollback reservation, site deletion, and
// cross-cluster transfer.
func LockSiteTx(ctx context.Context, tx *client.Client, siteID string) error {
	_, err := tx.RawExec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", siteID)
	return err
}

// RemoveSiteFromClusterTx cancels pending publishes for siteID, allocates a
// monotonic tombstone version strictly above every previously recorded version,
// and enqueues persistent disable tombstones for all non-disabled, non-revoked
// nodes in clusterID inside tx. Call NotifyClusterRemoval after tx commits to
// wake online nodes immediately.
func (s *Service) RemoveSiteFromClusterTx(
	ctx context.Context,
	tx *client.Client,
	clusterID, siteID string,
	siteVersion int64,
) (ClusterRemoval, error) {
	if clusterID == "" || siteID == "" {
		return ClusterRemoval{}, errors.New("cluster_id and site_id are required")
	}
	if err := LockSiteTx(ctx, tx, siteID); err != nil {
		return ClusterRemoval{}, err
	}
	tombstoneVersion, err := nextSiteTombstoneVersionTx(ctx, tx, siteID, siteVersion)
	if err != nil {
		return ClusterRemoval{}, err
	}
	if _, err := tx.RawExec(ctx, cancelPendingPublishJobsSQL, siteID, "site removed from cluster"); err != nil {
		return ClusterRemoval{}, err
	}
	if _, err := tx.RawExec(ctx, failDraftConfigVersionsSQL, siteID); err != nil {
		return ClusterRemoval{}, err
	}
	nodeIDs, err := edgecontrol.EnqueueClusterSiteTombstonesTx(ctx, tx, clusterID, siteID, tombstoneVersion)
	if err != nil {
		return ClusterRemoval{}, err
	}
	return ClusterRemoval{Version: tombstoneVersion, NodeIDs: nodeIDs}, nil
}

// NotifyClusterRemoval wakes nodes that received tombstone tasks after the
// surrounding transaction commits.
func (s *Service) NotifyClusterRemoval(ctx context.Context, removal ClusterRemoval) {
	if s == nil || len(removal.NodeIDs) == 0 || s.gateway == nil {
		return
	}
	if waker, ok := s.gateway.(nodeWaker); ok {
		waker.WakeNodes(ctx, removal.NodeIDs)
	}
}

func nextSiteTombstoneVersionTx(ctx context.Context, tx *client.Client, siteID string, siteVersion int64) (uint64, error) {
	floor := siteVersion
	if floor < 0 {
		floor = 0
	}
	type maxVersionRow struct {
		MaxVersion string `db:"max_version"`
	}
	rows, err := client.Raw[maxVersionRow](ctx, tx, maxSiteVersionSQL,
		siteID, strconv.FormatInt(floor, 10), edgeprotocol.TaskApplySiteConfig)
	if err != nil {
		return 0, err
	}
	var current uint64
	if len(rows) > 0 && strings.TrimSpace(rows[0].MaxVersion) != "" {
		current, err = strconv.ParseUint(strings.TrimSpace(rows[0].MaxVersion), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("parse max site version %q: %w", rows[0].MaxVersion, err)
		}
	}
	if current < uint64(floor) {
		current = uint64(floor)
	}
	if current >= math.MaxInt64 {
		return 0, fmt.Errorf("site %s has exhausted config version range", siteID)
	}
	return current + 1, nil
}
