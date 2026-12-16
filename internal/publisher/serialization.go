package publisher

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"

	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type rollbackPlan struct {
	ClusterID string         `json:"cluster_id,omitempty"`
	Version   int64          `json:"rollback_version"`
	Targets   []target       `json:"rollback_targets"`
	Results   []targetResult `json:"publish_results"`
}

// The queue owns per-site serialization and renews the lease during fanout.
// No transaction or dedicated connection is held while waiting for agents.
func (s *Service) execute(ctx context.Context, lease jobqueue.Lease) jobqueue.Outcome {
	jobs, err := client.Raw[model.PublishJob](ctx, s.db, `SELECT * FROM publish_jobs
		WHERE id=$1 AND status='RUNNING' AND lease_owner=$2 AND attempts=$3
		AND lease_until>clock_timestamp() AND cancel_requested_at IS NULL`, lease.ID, lease.WorkerID, lease.Attempt)
	if err != nil {
		return publishOutcome(model.JobStatusFAILED, nil, err, true)
	}
	if len(jobs) != 1 {
		return jobqueue.Outcome{Err: jobqueue.ErrLeaseLost, Retryable: true}
	}
	return s.executeLocked(ctx, &jobs[0])
}

func (s *Service) reserveRollback(ctx context.Context, job *model.PublishJob, expectedClusterID string, results []targetResult, targets []target) (plan rollbackPlan, err error) {
	err = s.db.Tx(ctx, func(tx *client.Client) error {
		// Use exactly the ordinary publication allocation lock.
		if err := LockSiteTx(ctx, tx, job.SiteId); err != nil {
			return err
		}
		currentSite, err := optionalRow(tx.Site.FindUnique(ctx, query.Site.Id.Equals(job.SiteId)))
		if err != nil {
			return err
		}
		if currentSite == nil || currentSite.ClusterId != expectedClusterID {
			return errSiteRemovedFromCluster
		}
		// Fence a worker whose lease was replaced while agents were responding.
		if job.LeaseOwner == nil {
			return jobqueue.ErrLeaseLost
		}
		locked, err := client.Raw[struct {
			ID string `db:"id"`
		}](ctx, tx, `SELECT id FROM publish_jobs
			WHERE id=$1 AND status='RUNNING' AND lease_owner=$2 AND attempts=$3
			AND lease_until>clock_timestamp() AND cancel_requested_at IS NULL FOR UPDATE`, job.Id, *job.LeaseOwner, job.Attempts)
		if err != nil {
			return err
		}
		if len(locked) != 1 {
			return jobqueue.ErrLeaseLost
		}
		latest, err := optionalRow(tx.ConfigVersion.Query().Where(query.ConfigVersion.SiteId.Equals(job.SiteId)).OrderBy(query.ConfigVersion.Version.Desc()).First(ctx))
		if err != nil {
			return err
		}
		plan = rollbackPlan{ClusterID: expectedClusterID, Version: nextPublishVersion(job.Version, nil, latest), Results: results, Targets: targets}
		previous, err := optionalRow(tx.ConfigVersion.Query().Where(
			query.ConfigVersion.SiteId.Equals(job.SiteId),
			query.ConfigVersion.Status.In(model.ConfigStatusPUBLISHED, model.ConfigStatusROLLED_BACK),
			query.ConfigVersion.Version.Lt(job.Version),
		).OrderBy(query.ConfigVersion.Version.Desc()).First(ctx))
		if err != nil {
			return err
		}
		rollback := s.rollbackSnapshot(job.SiteId, plan.Version, previous)
		if err = s.createSnapshot(ctx, tx, rollback); err != nil {
			return err
		}

		// Requests queued while this publish was running must follow its
		// compensation. Keep their old snapshots immutable and reserve copies.
		queued, err := tx.PublishJob.Query().Where(
			query.PublishJob.SiteId.Equals(job.SiteId), query.PublishJob.Version.Gt(job.Version),
			query.PublishJob.Status.In(model.JobStatusPENDING, model.JobStatusRUNNING),
		).OrderBy(query.PublishJob.Version.Asc()).Do(ctx)
		if err != nil {
			return err
		}
		for index, pending := range queued {
			old, err := optionalRow(tx.ConfigVersion.Query().Where(query.ConfigVersion.SiteId.Equals(job.SiteId), query.ConfigVersion.Version.Equals(pending.Version)).First(ctx))
			if err != nil {
				return err
			}
			if old == nil {
				return errors.New("queued publish snapshot not found")
			}
			config, err := s.decodeStoredConfig(old.ConfigJson)
			if err != nil {
				return err
			}
			config.Version = uint64(plan.Version + int64(index) + 1)
			if err = s.createSnapshot(ctx, tx, config); err != nil {
				return err
			}
			if _, err = tx.PublishJob.Update().Where(query.PublishJob.Id.Equals(pending.Id)).Set(query.PublishJob.Version.Set(int64(config.Version))).Do(ctx); err != nil {
				return err
			}
			if _, err = tx.ConfigVersion.Update().Where(query.ConfigVersion.Id.Equals(old.Id)).Set(query.ConfigVersion.Status.Set(model.ConfigStatusFAILED)).Do(ctx); err != nil {
				return err
			}
		}
		encoded, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		_, err = tx.PublishJob.Update().Where(query.PublishJob.Id.Equals(job.Id)).Set(query.PublishJob.CompensationJson.Set(encoded)).Do(ctx)
		return err
	})
	return plan, err
}

func (s *Service) createSnapshot(ctx context.Context, tx *client.Client, config edgeprotocol.SiteConfig) error {
	encoded, err := s.sealedConfigJSON(config)
	if err != nil {
		return err
	}
	hash := semanticConfigHash(config)
	_, err = tx.ConfigVersion.Create().Set(
		query.ConfigVersion.SiteId.Set(config.SiteID), query.ConfigVersion.Version.Set(int64(config.Version)),
		query.ConfigVersion.ConfigJson.Set(encoded), query.ConfigVersion.Hash.Set(hex.EncodeToString(hash[:])),
		query.ConfigVersion.Status.Set(model.ConfigStatusDRAFT),
	).Do(ctx)
	return err
}

func markSnapshot(ctx context.Context, tx *client.Client, siteID string, version int64, status model.ConfigStatus) error {
	count, err := tx.ConfigVersion.Update().Where(query.ConfigVersion.SiteId.Equals(siteID), query.ConfigVersion.Version.Equals(version)).Set(query.ConfigVersion.Status.Set(status)).DoMany(ctx)
	if err != nil {
		return err
	}
	if count != 1 {
		return errors.New("publication snapshot missing")
	}
	return nil
}

// Called by jobqueue while the current lease is locked. The conditional site
// update also fences transfers and newer versions committed during fanout.
func finalizePublication(ctx context.Context, tx *client.Client, job *model.PublishJob, clusterID string, version int64, status model.ConfigStatus, targets []target) error {
	count, err := tx.RawExec(ctx, `UPDATE sites SET version=$3,updated_at=NOW()
		WHERE id=$1 AND cluster_id=$2 AND version<=$3`, job.SiteId, clusterID, version)
	if err != nil {
		return err
	}
	if count != 1 {
		return errSiteRemovedFromCluster
	}
	if status == model.ConfigStatusROLLED_BACK {
		if err := markSnapshot(ctx, tx, job.SiteId, job.Version, model.ConfigStatusFAILED); err != nil {
			return err
		}
	}
	if err := markSnapshot(ctx, tx, job.SiteId, version, status); err != nil {
		return err
	}
	// Batch the node writes so finalization stays short for large clusters.
	if len(targets) == 0 {
		return nil
	}
	encoded, err := json.Marshal(targets)
	if err != nil {
		return err
	}
	_, err = tx.RawExec(ctx, `INSERT INTO node_site_config_versions (node_id,site_id,version,status,updated_at)
		SELECT n.id,$2,$3,$4,NOW()
		FROM jsonb_to_recordset($1::jsonb) AS target(node_id uuid)
		JOIN nodes n ON n.id=target.node_id AND n.cluster_id=$5
		ON CONFLICT (node_id,site_id) DO UPDATE
		SET version=EXCLUDED.version,status=EXCLUDED.status,updated_at=NOW()
		WHERE node_site_config_versions.version<=EXCLUDED.version`, encoded, job.SiteId, version, status, clusterID)
	return err
}
