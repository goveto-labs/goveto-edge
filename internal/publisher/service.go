// Package publisher renders, publishes, and rolls back edge site configuration.
package publisher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/certmanager"
	"goveto-edge/internal/configseal"
	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/node"
	sitepolicy "goveto-edge/internal/policy"
	siteconfig "goveto-edge/internal/site"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

// Dispatcher pushes a task to an edge node. It is an interface so tests can
// substitute a fake; note that a typed nil (e.g. a nil *edgecontrol.Gateway)
// stored here is a non-nil interface and panics on Dispatch.
type Dispatcher interface {
	Dispatch(context.Context, string, string, any, any) error
}

type Service struct {
	db                *client.Client
	certificateCipher *node.CredentialCipher
	derivationCipher  *node.CredentialCipher
	configSecrets     *configseal.Sealer
	gateway           Dispatcher
	jobs              *jobqueue.Manager
	concurrency       int
}

type EnqueueMode string

const (
	EnqueueCreated          EnqueueMode = "CREATED"
	EnqueuePendingUpdated   EnqueueMode = "PENDING_UPDATED"
	EnqueueRunningReused    EnqueueMode = "RUNNING_REUSED"
	EnqueueCurrentReused    EnqueueMode = "CURRENT_REUSED"
	EnqueueIdempotentReused EnqueueMode = "IDEMPOTENT_REUSED"
)

type EnqueueResult struct {
	Job  *model.PublishJob
	Mode EnqueueMode
}

func New(db *client.Client, cipher *node.CredentialCipher, gateway *edgecontrol.Gateway) *Service {
	return NewWithCiphers(db, cipher, cipher, cipher, gateway)
}

// NewWithCiphers wires independent ciphers for certificates, WAF derivation,
// and config-snapshot sealing. A nil configSecretCipher panics: publishing
// must not persist plaintext secrets.
func NewWithCiphers(db *client.Client, certificateCipher, derivationCipher, configSecretCipher *node.CredentialCipher, gateway *edgecontrol.Gateway) *Service {
	if configSecretCipher == nil {
		panic("publisher: config secret cipher is required")
	}
	var dispatcher Dispatcher
	if gateway != nil {
		dispatcher = gateway
	}
	return &Service{
		db: db, certificateCipher: certificateCipher, derivationCipher: derivationCipher,
		configSecrets: configseal.New(configSecretCipher),
		gateway:       dispatcher, jobs: jobqueue.New(db), concurrency: 8,
	}
}

// ConfigRewrapFailure identifies a snapshot that could not be migrated.
type ConfigRewrapFailure struct {
	VersionID string
	SiteID    string
	Version   int64
	Err       error
}

// ConfigRewrapResult reports corrupt or unreadable snapshots skipped during
// startup rewrap so one bad row cannot take the control plane down.
type ConfigRewrapResult struct {
	Skipped []ConfigRewrapFailure
}

// optionalRow maps absent publish history to nil while preserving database errors.
func optionalRow[T any](row *T, err error) (*T, error) {
	return storage.Optional(row, err)
}

// RewrapSecrets reseals config_versions snapshots onto the current primary
// key, including leftover plaintext from the pre-sealing migration window.
// Historical snapshots are pruned first so a large pre-sealing history cannot
// exhaust the startup deadline; remaining rows that outlive the context are
// skipped like corrupt snapshots so one timeout cannot refuse boot.
func (s *Service) RewrapSecrets(ctx context.Context) (ConfigRewrapResult, error) {
	if err := s.PruneSnapshots(ctx); err != nil {
		if ctx.Err() != nil {
			return ConfigRewrapResult{}, nil
		}
		return ConfigRewrapResult{}, fmt.Errorf("prune config snapshots before rewrap: %w", err)
	}
	versions, err := s.db.ConfigVersion.Query().Do(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ConfigRewrapResult{}, nil
		}
		return ConfigRewrapResult{}, err
	}
	return rewrapConfigVersionRows(ctx, versions, s.configSecrets.RewrapSiteConfigSecrets, func(id string, encoded []byte) error {
		_, err := s.db.ConfigVersion.Update().
			Where(query.ConfigVersion.Id.Equals(id)).
			Set(query.ConfigVersion.ConfigJson.Set(encoded)).
			Do(ctx)
		return err
	})
}

func rewrapConfigVersionRows(
	ctx context.Context,
	versions []model.ConfigVersion,
	rewrap func(siteID string, version uint64, config *edgeprotocol.SiteConfig) (bool, error),
	persist func(id string, encoded []byte) error,
) (ConfigRewrapResult, error) {
	result := ConfigRewrapResult{}
	skipRemaining := func(from int, err error) {
		for index := from; index < len(versions); index++ {
			row := &versions[index]
			result.Skipped = append(result.Skipped, ConfigRewrapFailure{
				VersionID: row.Id, SiteID: row.SiteId, Version: row.Version, Err: err,
			})
		}
	}
	for index := range versions {
		if err := ctx.Err(); err != nil {
			skipRemaining(index, err)
			return result, nil
		}
		row := &versions[index]
		skip := func(err error) {
			result.Skipped = append(result.Skipped, ConfigRewrapFailure{
				VersionID: row.Id, SiteID: row.SiteId, Version: row.Version, Err: err,
			})
		}
		var config edgeprotocol.SiteConfig
		if err := json.Unmarshal(row.ConfigJson, &config); err != nil {
			skip(err)
			continue
		}
		changed, rewrapErr := rewrap(row.SiteId, uint64(row.Version), &config)
		if rewrapErr != nil {
			skip(rewrapErr)
			continue
		}
		if !changed {
			continue
		}
		encoded, marshalErr := json.Marshal(config)
		if marshalErr != nil {
			skip(marshalErr)
			continue
		}
		if err := persist(row.Id, encoded); err != nil {
			if ctx.Err() != nil {
				skipRemaining(index, ctx.Err())
				return result, nil
			}
			return result, fmt.Errorf("persist rewrapped config version %s: %w", row.Id, err)
		}
	}
	return result, nil
}

// EnqueueCluster republishes every site after the cluster's available node set
// changes, for example when a freshly installed node becomes online.
func (s *Service) EnqueueCluster(ctx context.Context, clusterID string) error {
	sites, err := s.db.Site.Query().
		Where(query.Site.ClusterId.Equals(clusterID)).
		Do(ctx)
	if err != nil {
		return err
	}
	var enqueueErrors []error
	for index := range sites {
		if _, enqueueErr := s.Enqueue(ctx, sites[index].Id); enqueueErr != nil {
			enqueueErrors = append(enqueueErrors, fmt.Errorf("site %s: %w", sites[index].Id, enqueueErr))
		}
	}
	return errors.Join(enqueueErrors...)
}

// EnqueueAll republishes all sites after a node-wide managed asset changes.
func (s *Service) EnqueueAll(ctx context.Context) error {
	sites, err := s.db.Site.Query().Do(ctx)
	if err != nil {
		return err
	}
	var enqueueErrors []error
	for index := range sites {
		if _, enqueueErr := s.Enqueue(ctx, sites[index].Id); enqueueErr != nil {
			enqueueErrors = append(enqueueErrors, fmt.Errorf("site %s: %w", sites[index].Id, enqueueErr))
		}
	}
	return errors.Join(enqueueErrors...)
}

func (s *Service) Enqueue(ctx context.Context, siteID string) (*model.PublishJob, error) {
	result, err := s.EnqueueDetailed(ctx, siteID)
	return result.Job, err
}

// EnqueueACMEChallenge enqueues a site publish for presenting or cleaning up an
// ACME HTTP-01 challenge. Unlike Enqueue, it tolerates expired or unavailable
// bound certificates so automatic renewal cannot deadlock after expiry.
func (s *Service) EnqueueACMEChallenge(ctx context.Context, siteID string) (*model.PublishJob, error) {
	result, err := s.enqueueWithOptions(ctx, siteID, "", publishBuildOptions{allowExpiredCertificates: true})
	return result.Job, err
}

func (s *Service) EnqueueIdempotent(ctx context.Context, siteID, idempotencyKey string) (*model.PublishJob, error) {
	result, err := s.EnqueueIdempotentDetailed(ctx, siteID, idempotencyKey)
	return result.Job, err
}

func (s *Service) EnqueueDetailed(ctx context.Context, siteID string) (EnqueueResult, error) {
	return s.EnqueueIdempotentDetailed(ctx, siteID, "")
}

func (s *Service) EnqueueIdempotentDetailed(ctx context.Context, siteID, idempotencyKey string) (EnqueueResult, error) {
	return s.enqueueWithOptions(ctx, siteID, idempotencyKey, publishBuildOptions{})
}

func (s *Service) enqueueWithOptions(ctx context.Context, siteID, idempotencyKey string, opts publishBuildOptions) (EnqueueResult, error) {
	if err := jobqueue.ValidateIdempotencyKey(idempotencyKey); err != nil {
		return EnqueueResult{}, err
	}
	var job *model.PublishJob
	mode := EnqueueCreated
	err := s.db.Tx(ctx, func(tx *client.Client) error {
		if idempotencyKey != "" {
			if _, err := tx.RawExec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "publish:"+idempotencyKey); err != nil {
				return err
			}
			existing, err := optionalRow(tx.PublishJob.Query().Where(query.PublishJob.IdempotencyKey.Equals(&idempotencyKey)).First(ctx))
			if err != nil {
				return err
			}
			if existing != nil {
				if existing.SiteId != siteID {
					return fmt.Errorf("%w: key is already used by another publish request", jobqueue.ErrIdempotencyConflict)
				}
				job = existing
				mode = EnqueueIdempotentReused
				return nil
			}
		}
		// Serialize version allocation and the active-job check per site.
		if err := LockSiteTx(ctx, tx, siteID); err != nil {
			return err
		}

		site, err := optionalRow(tx.Site.FindUnique(ctx, query.Site.Id.Equals(siteID)))
		if err != nil {
			return err
		}
		if site == nil {
			return fmt.Errorf("site %s not found", siteID)
		}

		// Lock the pending job as well: the queue claim must not dispatch
		// this snapshot while it is being coalesced with a newer edit.
		pendingRows, pendingErr := client.Raw[model.PublishJob](ctx, tx, `SELECT * FROM publish_jobs
			WHERE site_id=$1 AND status='PENDING' AND attempts=0 AND compensation_json IS NULL
			ORDER BY created_at DESC LIMIT 1 FOR UPDATE`, siteID)
		if pendingErr != nil {
			return pendingErr
		}
		var pending *model.PublishJob
		if len(pendingRows) > 0 {
			pending = &pendingRows[0]
		}
		var running *model.PublishJob
		if pending == nil {
			running, err = optionalRow(tx.PublishJob.Query().
				Where(
					query.PublishJob.SiteId.Equals(siteID),
					query.PublishJob.Status.In(model.JobStatusRUNNING, model.JobStatusPENDING),
					query.PublishJob.CompensationJson.IsNull(),
				).
				OrderBy(query.PublishJob.CreatedAt.Desc()).
				First(ctx))
			if err != nil {
				return err
			}
		}

		var latest *model.ConfigVersion
		if pending == nil {
			latest, err = optionalRow(tx.ConfigVersion.Query().
				Where(query.ConfigVersion.SiteId.Equals(siteID)).
				OrderBy(query.ConfigVersion.Version.Desc()).
				First(ctx))
			if err != nil {
				return err
			}
		}
		version := nextPublishVersion(site.Version, pending, latest)

		config, targets, err := s.buildWithOptions(tx, ctx, site, uint64(version), opts)
		if err != nil {
			return err
		}

		configJSON, err := s.sealedConfigJSON(config)
		if err != nil {
			return err
		}

		targetJSON, err := json.Marshal(targets)
		if err != nil {
			return err
		}
		if running != nil && canCoalesceIdempotencyKey(running, idempotencyKey) {
			runningConfig, loadErr := optionalRow(tx.ConfigVersion.Query().
				Where(
					query.ConfigVersion.SiteId.Equals(siteID),
					query.ConfigVersion.Version.Equals(running.Version),
				).
				First(ctx))
			if loadErr != nil {
				return loadErr
			}
			if runningConfig != nil && s.samePublishRequest(config, targets, runningConfig.ConfigJson, running.Targets) {
				if idempotencyKey != "" && running.IdempotencyKey == nil {
					running, err = tx.PublishJob.Update().
						Where(query.PublishJob.Id.Equals(running.Id)).
						Set(query.PublishJob.IdempotencyKey.Set(idempotencyKey)).
						Do(ctx)
					if err != nil {
						return err
					}
				}
				job = running
				mode = EnqueueRunningReused
				return nil
			}
		}
		if pending == nil && running == nil && site.Version > 0 {
			currentConfig, loadErr := optionalRow(tx.ConfigVersion.Query().Where(
				query.ConfigVersion.SiteId.Equals(siteID),
				query.ConfigVersion.Version.Equals(site.Version),
				query.ConfigVersion.Status.Equals(model.ConfigStatusPUBLISHED),
			).First(ctx))
			if loadErr != nil {
				return loadErr
			}
			currentJob, loadErr := optionalRow(tx.PublishJob.Query().Where(
				query.PublishJob.SiteId.Equals(siteID),
				query.PublishJob.Version.Equals(site.Version),
				query.PublishJob.Status.Equals(model.JobStatusSUCCEEDED),
			).OrderBy(query.PublishJob.CreatedAt.Desc()).First(ctx))
			if loadErr != nil {
				return loadErr
			}
			if currentConfig != nil && currentJob != nil &&
				s.samePublishRequest(config, targets, currentConfig.ConfigJson, currentJob.Targets) {
				job = currentJob
				mode = EnqueueCurrentReused
				return nil
			}
		}

		hash := semanticConfigHash(config)
		if pending != nil {
			if _, err = tx.ConfigVersion.Update().
				Where(
					query.ConfigVersion.SiteId.Equals(siteID),
					query.ConfigVersion.Version.Equals(version),
					query.ConfigVersion.Status.Equals(model.ConfigStatusDRAFT),
				).
				Set(
					query.ConfigVersion.ConfigJson.Set(configJSON),
					query.ConfigVersion.Hash.Set(hex.EncodeToString(hash[:])),
				).
				DoMany(ctx); err != nil {
				return err
			}

			sets := []query.PublishJobSetClause{query.PublishJob.Targets.Set(targetJSON)}
			if idempotencyKey != "" && pending.IdempotencyKey == nil {
				sets = append(sets, query.PublishJob.IdempotencyKey.Set(idempotencyKey))
			}
			job, err = tx.PublishJob.Update().
				Where(
					query.PublishJob.Id.Equals(pending.Id),
					query.PublishJob.Status.Equals(model.JobStatusPENDING),
				).
				Set(sets...).
				Do(ctx)
			mode = EnqueuePendingUpdated
			return err
		}

		if _, err = tx.ConfigVersion.Create().
			Set(
				query.ConfigVersion.SiteId.Set(siteID),
				query.ConfigVersion.Version.Set(version),
				query.ConfigVersion.ConfigJson.Set(configJSON),
				query.ConfigVersion.Hash.Set(hex.EncodeToString(hash[:])),
				query.ConfigVersion.Status.Set(model.ConfigStatusDRAFT),
			).
			Do(ctx); err != nil {
			return err
		}

		sets := []query.PublishJobSetClause{
			query.PublishJob.SiteId.Set(siteID),
			query.PublishJob.Version.Set(version),
			query.PublishJob.Targets.Set(targetJSON),
			query.PublishJob.Status.Set(model.JobStatusPENDING),
		}
		if idempotencyKey != "" {
			sets = append(sets, query.PublishJob.IdempotencyKey.Set(idempotencyKey))
		}
		job, err = tx.PublishJob.Create().Set(sets...).Do(ctx)
		return err
	})
	return EnqueueResult{Job: job, Mode: mode}, err
}

// sealedConfigJSON marshals a storage copy of the config with sensitive
// fields sealed to the config's own site and version. The plaintext argument
// is left untouched so semantic hashing and coalescing comparisons keep
// operating on plaintext.
func (s *Service) sealedConfigJSON(config edgeprotocol.SiteConfig) ([]byte, error) {
	plain, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	var stored edgeprotocol.SiteConfig
	if err = json.Unmarshal(plain, &stored); err != nil {
		return nil, err
	}
	if err = s.configSecrets.SealSiteConfigSecrets(stored.SiteID, stored.Version, &stored); err != nil {
		return nil, fmt.Errorf("seal site config snapshot: %w", err)
	}
	return json.Marshal(stored)
}

func semanticConfigHash(config edgeprotocol.SiteConfig) [sha256.Size]byte {
	config.Version = 0
	encoded, _ := json.Marshal(config)
	return sha256.Sum256(encoded)
}

func canCoalesceIdempotencyKey(job *model.PublishJob, key string) bool {
	return key == "" || job.IdempotencyKey == nil || *job.IdempotencyKey == key
}

func (s *Service) samePublishRequest(
	config edgeprotocol.SiteConfig,
	targets []target,
	existingConfigJSON, existingTargetsJSON []byte,
) bool {
	var existingConfig edgeprotocol.SiteConfig
	var existingTargets []target
	if json.Unmarshal(existingConfigJSON, &existingConfig) != nil ||
		json.Unmarshal(existingTargetsJSON, &existingTargets) != nil {
		return false
	}
	// Stored snapshots carry sealed secrets; compare the unsealed semantic
	// form. Envelope nonces differ per encryption, so comparing ciphertext
	// would make every publish look unique and defeat coalescing.
	if s.configSecrets != nil {
		if s.configSecrets.UnsealSiteConfigSecrets(existingConfig.SiteID, existingConfig.Version, &existingConfig) != nil {
			return false
		}
	}
	config.Version = 0
	existingConfig.Version = 0
	configJSON, configErr := json.Marshal(config)
	existingJSON, existingErr := json.Marshal(existingConfig)
	return configErr == nil && existingErr == nil && bytes.Equal(configJSON, existingJSON) &&
		sameTargetSet(targets, existingTargets)
}

func sameTargetSet(left, right []target) bool {
	if len(left) != len(right) {
		return false
	}
	counts := make(map[string]int, len(left))
	for _, item := range left {
		counts[item.NodeID]++
	}
	for _, item := range right {
		counts[item.NodeID]--
		if counts[item.NodeID] < 0 {
			return false
		}
	}
	return true
}

func nextPublishVersion(siteVersion int64, pending *model.PublishJob, latest *model.ConfigVersion) int64 {
	if pending != nil {
		return pending.Version
	}
	version := siteVersion + 1
	if latest != nil && latest.Version >= version {
		return latest.Version + 1
	}
	return version
}

func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	pruneTicker := time.NewTicker(snapshotPruneInterval)
	defer ticker.Stop()
	defer pruneTicker.Stop()
	if err := s.PruneSnapshots(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("prune config snapshots", "error", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runOne(ctx)
		case <-pruneTicker.C:
			if err := s.PruneSnapshots(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("prune config snapshots", "error", err)
			}
		}
	}
}

// snapshotRetentionPerSite bounds how many recent config snapshots each site
// keeps. Sealed snapshots carry credential material; bounding their lifetime
// shrinks the blast radius of a database disclosure.
const (
	snapshotRetentionPerSite = 20
	snapshotPruneInterval    = time.Hour
)

// PruneSnapshots deletes superseded config snapshots beyond the retention
// window. It always keeps the site's live version and the newest published or
// rolled-back baseline, so rollback and the publish baseline view keep
// working after pruning.
func (s *Service) PruneSnapshots(ctx context.Context) error {
	sites, err := s.db.Site.Query().Do(ctx)
	if err != nil {
		return err
	}
	versions, err := s.db.ConfigVersion.Query().Do(ctx)
	if err != nil {
		return err
	}
	ids := pruneConfigVersionIDs(sites, versions, snapshotRetentionPerSite)
	if len(ids) == 0 {
		return nil
	}
	if _, err = s.db.ConfigVersion.Delete().Where(query.ConfigVersion.Id.In(ids...)).DoMany(ctx); err != nil {
		return fmt.Errorf("delete pruned config snapshots: %w", err)
	}
	return nil
}

// pruneConfigVersionIDs picks superseded snapshot IDs: per site, keep the
// newest `keep` terminal versions, the site's live version, and the newest
// published or rolled-back baseline. Draft rows are never pruned because a
// pending publish job may still be about to execute them; everything else is
// deletable.
func pruneConfigVersionIDs(sites []model.Site, versions []model.ConfigVersion, keep int) []string {
	if keep < 1 {
		keep = 1
	}
	terminal := func(status model.ConfigStatus) bool {
		return status == model.ConfigStatusPUBLISHED || status == model.ConfigStatusFAILED ||
			status == model.ConfigStatusROLLED_BACK
	}
	type siteState struct {
		live        int64
		kept        int
		baselineSet bool
	}
	states := make(map[string]*siteState, len(sites))
	for index := range sites {
		states[sites[index].Id] = &siteState{live: sites[index].Version}
	}
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].SiteId != versions[j].SiteId {
			return versions[i].SiteId < versions[j].SiteId
		}
		return versions[i].Version > versions[j].Version
	})
	var pruned []string
	for index := range versions {
		row := &versions[index]
		state, known := states[row.SiteId]
		if !known {
			// Orphaned rows (site deleted mid-flight) are always deletable,
			// including drafts: nothing can publish them any more.
			pruned = append(pruned, row.Id)
			continue
		}
		if !terminal(row.Status) {
			continue
		}
		isBaseline := restorableConfigStatus(row.Status)
		if state.kept < keep || row.Version == state.live {
			if isBaseline {
				state.baselineSet = true
			}
			state.kept++
			continue
		}
		if isBaseline && !state.baselineSet {
			state.baselineSet = true
			continue
		}
		pruned = append(pruned, row.Id)
	}
	return pruned
}

func restorableConfigStatus(status model.ConfigStatus) bool {
	return status == model.ConfigStatusPUBLISHED || status == model.ConfigStatusROLLED_BACK
}

func (s *Service) runOne(ctx context.Context) {
	_, err := s.jobs.RunOne(ctx, jobqueue.Publish, 15*time.Minute, s.execute)
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("publish job worker", "error", err)
	}
}

type target struct {
	NodeID string `json:"node_id"`
}
type targetResult struct {
	NodeID     string `json:"node_id"`
	Success    bool   `json:"success"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (s *Service) executeLocked(ctx context.Context, job *model.PublishJob) jobqueue.Outcome {
	if job.CompensationJson != nil {
		var plan rollbackPlan
		if err := json.Unmarshal(*job.CompensationJson, &plan); err != nil {
			return publishOutcome(model.JobStatusFAILED, nil, err, false)
		}
		if plan.Version > 0 {
			return s.finishRollback(ctx, job, plan)
		}
	}
	site, err := optionalRow(s.db.Site.FindUnique(ctx, query.Site.Id.Equals(job.SiteId)))
	if err != nil {
		return publishOutcome(model.JobStatusFAILED, nil, err, true)
	}
	if site == nil {
		err = errors.New("publish site not found")
		return publishOutcome(model.JobStatusFAILED, nil, err, false)
	}
	if job.Version < site.Version {
		return supersededOutcome(job, nil, errors.New("publish superseded by a newer site version"))
	}

	version, err := optionalRow(s.db.ConfigVersion.Query().
		Where(
			query.ConfigVersion.SiteId.Equals(job.SiteId),
			query.ConfigVersion.Version.Equals(job.Version),
		).
		First(ctx))
	if err != nil {
		return publishOutcome(model.JobStatusFAILED, nil, err, true)
	}
	if version == nil {
		err = errors.New("publish config version not found")
		return publishOutcome(model.JobStatusFAILED, nil, err, false)
	}

	config, err := s.decodeStoredConfig(version.ConfigJson)
	if err != nil {
		return publishOutcome(model.JobStatusFAILED, nil, err, false)
	}
	var targets []target
	if err = json.Unmarshal(job.Targets, &targets); err != nil {
		return publishOutcome(model.JobStatusFAILED, nil, err, false)
	}
	results := s.fanout(ctx, config, targets)
	succeeded, failed := successfulTargets(results, targets)
	if len(failed) == 0 {
		currentSite, reloadErr := optionalRow(s.db.Site.FindUnique(ctx, query.Site.Id.Equals(site.Id)))
		if reloadErr != nil {
			return publishOutcome(model.JobStatusFAILED, results, reloadErr, true)
		}
		if currentSite == nil || currentSite.ClusterId != site.ClusterId {
			return supersededOutcome(job, results, errSiteRemovedFromCluster)
		}
		outcome := publishOutcome(model.JobStatusSUCCEEDED, results, nil, false)
		outcome.Finalize = func(ctx context.Context, tx *client.Client) error {
			return finalizePublication(ctx, tx, job, site.ClusterId, job.Version, model.ConfigStatusPUBLISHED, succeeded)
		}
		return outcome
	}

	if len(succeeded) == 0 {
		outcome := publishOutcome(model.JobStatusFAILED, results, allTargetsRejectedError(failed), false)
		outcome.Finalize = func(ctx context.Context, tx *client.Client) error {
			return markSnapshot(ctx, tx, job.SiteId, job.Version, model.ConfigStatusFAILED)
		}
		return outcome
	}

	plan, err := s.reserveRollback(ctx, job, site.ClusterId, results, succeeded)
	if err != nil {
		if errors.Is(err, errSiteRemovedFromCluster) {
			return publishOutcome(model.JobStatusFAILED, results, err, false)
		}
		return publishOutcome(model.JobStatusFAILED, results, err, true)
	}
	return s.finishRollback(ctx, job, plan)
}

func supersededOutcome(job *model.PublishJob, results []targetResult, reason error) jobqueue.Outcome {
	outcome := publishOutcome(model.JobStatusFAILED, results, reason, false)
	outcome.Finalize = func(ctx context.Context, tx *client.Client) error {
		_, err := tx.ConfigVersion.Update().Where(
			query.ConfigVersion.SiteId.Equals(job.SiteId),
			query.ConfigVersion.Version.Equals(job.Version),
			query.ConfigVersion.Status.Equals(model.ConfigStatusDRAFT),
		).Set(query.ConfigVersion.Status.Set(model.ConfigStatusFAILED)).DoMany(ctx)
		return err
	}
	return outcome
}

func (s *Service) finishRollback(ctx context.Context, job *model.PublishJob, plan rollbackPlan) (outcome jobqueue.Outcome) {
	defer func() { outcome.Compensation = plan }()
	version, err := optionalRow(s.db.ConfigVersion.Query().Where(
		query.ConfigVersion.SiteId.Equals(job.SiteId), query.ConfigVersion.Version.Equals(plan.Version),
	).First(ctx))
	if err != nil || version == nil {
		if err == nil {
			err = errors.New("reserved rollback snapshot not found")
		}
		return rollbackOutcome(plan.Results, err, true)
	}
	rollback, err := s.decodeStoredConfig(version.ConfigJson)
	if err != nil {
		return publishOutcome(model.JobStatusFAILED, plan.Results, err, false)
	}
	site, err := optionalRow(s.db.Site.FindUnique(ctx, query.Site.Id.Equals(job.SiteId)))
	if err != nil {
		return rollbackOutcome(plan.Results, err, true)
	}
	if site == nil || (plan.ClusterID != "" && site.ClusterId != plan.ClusterID) || site.Version > plan.Version {
		return rollbackOutcome(plan.Results, errSiteRemovedFromCluster, false)
	}
	pending := pendingRollbackTargets(plan)
	rollbackResults := s.fanout(ctx, rollback, pending)
	mergeRollbackResults(plan.Results, rollbackResults)
	if !allSucceeded(rollbackResults) {
		err := errors.New("rollback incomplete; retrying outstanding nodes")
		recordRollback(ctx, s.db, job.SiteId, job.Version, plan.Version, plan.Results, rollbackResults, false, err)
		return rollbackOutcome(plan.Results, err, true)
	}
	outcome = rollbackOutcome(plan.Results, errors.New("one or more nodes rejected the configuration; successful nodes were rolled back"), false)
	outcome.Finalize = func(ctx context.Context, tx *client.Client) error {
		if err := finalizePublication(ctx, tx, job, site.ClusterId, plan.Version, model.ConfigStatusROLLED_BACK, plan.Targets); err != nil {
			return err
		}
		recordRollback(ctx, tx, job.SiteId, job.Version, plan.Version, plan.Results, rollbackResults, true, nil)
		return nil
	}
	return outcome
}

func pendingRollbackTargets(plan rollbackPlan) []target {
	done := make(map[string]bool, len(plan.Results))
	for _, result := range plan.Results {
		done[result.NodeID] = result.RolledBack
	}
	var pending []target
	for _, item := range plan.Targets {
		if !done[item.NodeID] {
			pending = append(pending, item)
		}
	}
	return pending
}

func mergeRollbackResults(results, rolled []targetResult) {
	byNode := make(map[string]targetResult, len(rolled))
	for _, r := range rolled {
		byNode[r.NodeID] = r
	}
	for i, r := range results {
		if update, ok := byNode[r.NodeID]; ok {
			results[i].RolledBack = update.Success
			results[i].Error = ""
			if !update.Success {
				results[i].Error = "rollback: " + update.Error
			}
		}
	}
}

// decodeStoredConfig unseals a persisted snapshot so fan-out never pushes
// envelope strings to a node as TLS keys. Dispatch reseals the copy it
// writes to agent_tasks.
func (s *Service) decodeStoredConfig(raw []byte) (edgeprotocol.SiteConfig, error) {
	var config edgeprotocol.SiteConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		return edgeprotocol.SiteConfig{}, err
	}
	if err := s.configSecrets.UnsealSiteConfigSecrets(config.SiteID, config.Version, &config); err != nil {
		return edgeprotocol.SiteConfig{}, fmt.Errorf("unseal site config: %w", err)
	}
	return config, nil
}

// rollbackSnapshot builds the plaintext config fanned out after a partial
// publish failure. Missing history, unreadable JSON, and unseal failures
// collapse to a disable tombstone so a first publish cannot panic and a
// sealed envelope is never delivered as a credential.
func (s *Service) rollbackSnapshot(siteID string, rollbackVersion int64, previous *model.ConfigVersion) edgeprotocol.SiteConfig {
	tombstone := edgeprotocol.SiteConfig{
		SiteID: siteID, Version: uint64(rollbackVersion), Disabled: true,
	}
	if previous == nil {
		return tombstone
	}
	var rollback edgeprotocol.SiteConfig
	if err := json.Unmarshal(previous.ConfigJson, &rollback); err != nil {
		slog.Warn("rollback snapshot could not be decoded; disabling the site instead",
			"site_id", siteID, "version", previous.Version, "error", err)
		return tombstone
	}
	if err := s.configSecrets.UnsealSiteConfigSecrets(previous.SiteId, uint64(previous.Version), &rollback); err != nil {
		slog.Warn("rollback snapshot could not be unsealed; disabling the site instead",
			"site_id", siteID, "version", previous.Version, "error", err)
		return tombstone
	}
	rollback.SiteID = siteID
	rollback.Version = uint64(rollbackVersion)
	return rollback
}

// persistableRollbackJSON seals the rollback snapshot for its new version
// row. Seal failure persists a tombstone rather than plaintext secrets.
func (s *Service) persistableRollbackJSON(rollback edgeprotocol.SiteConfig) []byte {
	if err := s.configSecrets.SealSiteConfigSecrets(rollback.SiteID, rollback.Version, &rollback); err != nil {
		slog.Error("seal rollback snapshot", "site_id", rollback.SiteID, "version", rollback.Version, "error", err)
		rollback = edgeprotocol.SiteConfig{SiteID: rollback.SiteID, Version: rollback.Version, Disabled: true}
	}
	encoded, _ := json.Marshal(rollback)
	return encoded
}

func allTargetsRejectedError(results []targetResult) error {
	const maxDetails = 3
	details := make([]string, 0, min(len(results), maxDetails))
	for index, result := range results {
		if index == maxDetails {
			break
		}
		reason := result.Error
		if reason == "" {
			reason = "unknown error"
		}
		details = append(details, fmt.Sprintf("node %s: %s", result.NodeID, reason))
	}
	message := "all nodes rejected the configuration"
	if len(details) > 0 {
		message += ": " + strings.Join(details, "; ")
	}
	if len(results) > maxDetails {
		message += fmt.Sprintf("; and %d more", len(results)-maxDetails)
	}
	return errors.New(message)
}

func recordRollback(
	ctx context.Context, db *client.Client,
	siteID string,
	failedVersion, rollbackVersion int64,
	publishResults, rollbackResults []targetResult,
	complete bool,
	rollbackErr error,
) {
	audit.RecordSystem(
		ctx, audit.New(db), "site.rollback", "site", siteID,
		map[string]any{"failed_version": failedVersion, "publish_results": publishResults},
		map[string]any{"rollback_version": rollbackVersion, "complete": complete, "rollback_results": rollbackResults},
		rollbackErr,
	)
}

func allSucceeded(results []targetResult) bool {
	for _, result := range results {
		if !result.Success {
			return false
		}
	}
	return true
}

func (s *Service) fanout(ctx context.Context, config edgeprotocol.SiteConfig, targets []target) []targetResult {
	results := make([]targetResult, len(targets))
	semaphore := make(chan struct{}, s.concurrency)
	var wg sync.WaitGroup
	for index, item := range targets {
		index, item := index, item
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results[index] = targetResult{NodeID: item.NodeID, Error: ctx.Err().Error()}
				return
			}
			dispatchCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			var applied edgecontrol.ApplySiteResult
			err := s.gateway.Dispatch(dispatchCtx, item.NodeID, edgeprotocol.TaskApplySiteConfig, config, &applied)
			results[index] = targetResult{NodeID: item.NodeID, Success: err == nil}
			if err != nil {
				results[index].Error = err.Error()
			}
		}()
	}
	wg.Wait()
	return results
}

func successfulTargets(results []targetResult, targets []target) ([]target, []targetResult) {
	byID := map[string]target{}
	for _, item := range targets {
		byID[item.NodeID] = item
	}
	success := make([]target, 0)
	failed := make([]targetResult, 0)
	for _, result := range results {
		if result.Success {
			success = append(success, byID[result.NodeID])
		} else {
			failed = append(failed, result)
		}
	}
	return success, failed
}

func publishOutcome(status model.JobStatus, results any, executionErr error, retryable bool) jobqueue.Outcome {
	result := map[string]any{"results": results, "error": errorString(executionErr)}
	var compensation any
	if targetResults, ok := results.([]targetResult); ok {
		for _, item := range targetResults {
			if item.RolledBack {
				retryable = false
				compensation = map[string]any{"rollback_results": targetResults}
				break
			}
		}
	}
	if status == model.JobStatusSUCCEEDED {
		retryable = false
	}
	return jobqueue.Outcome{Result: result, Compensation: compensation, Err: executionErr, Retryable: retryable}
}

// The persisted compensation plan makes retries after a database failure safe:
// they resume the reserved rollback instead of redispatching the failed config.
func rollbackOutcome(results []targetResult, executionErr error, retryable bool) jobqueue.Outcome {
	outcome := publishOutcome(model.JobStatusFAILED, results, executionErr, false)
	outcome.Retryable = retryable
	return outcome
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

type publishBuildOptions struct {
	allowExpiredCertificates bool
}

type resolvedSiteCertificates struct {
	certificates    []edgeprotocol.CertificateConfig
	revokedAttached bool
	expiredRetained bool
	expiredSkipped  bool
}

func (s *Service) build(ctx context.Context, site *model.Site, version uint64) (edgeprotocol.SiteConfig, []target, error) {
	return s.buildWith(s.db, ctx, site, version)
}

func (s *Service) buildWith(db *client.Client, ctx context.Context, site *model.Site, version uint64) (edgeprotocol.SiteConfig, []target, error) {
	return s.buildWithOptions(db, ctx, site, version, publishBuildOptions{})
}

func (s *Service) buildWithOptions(db *client.Client, ctx context.Context, site *model.Site, version uint64, opts publishBuildOptions) (edgeprotocol.SiteConfig, []target, error) {
	domains, err := db.SiteDomain.Query().
		Where(query.SiteDomain.SiteId.Equals(site.Id)).
		Do(ctx)
	if err != nil {
		return edgeprotocol.SiteConfig{}, nil, err
	}

	listener, err := db.SiteListenerConfig.FindUnique(ctx, query.SiteListenerConfig.SiteId.Equals(site.Id))
	if err != nil {
		return edgeprotocol.SiteConfig{}, nil, err
	}

	pool, err := db.OriginPool.FindUnique(ctx, query.OriginPool.Id.Equals(site.OriginPoolId))
	if err != nil {
		return edgeprotocol.SiteConfig{}, nil, err
	}

	backends, err := db.OriginBackend.Query().
		Where(
			query.OriginBackend.OriginPoolId.Equals(pool.Id),
			query.OriginBackend.Enabled.Equals(true),
		).
		Do(ctx)
	if err != nil {
		return edgeprotocol.SiteConfig{}, nil, err
	}

	config := edgeprotocol.SiteConfig{
		SiteID:    site.Id,
		Version:   version,
		Disabled:  site.Status == model.SiteStatusDISABLED,
		Scheduler: pool.Scheduler,
		Listener: edgeprotocol.ListenerConfig{
			HTTPEnabled:           listener.HttpEnabled,
			HTTPPort:              listener.HttpPort,
			RedirectHTTPToHTTPS:   listener.RedirectHttpToHttps,
			HTTPSEnabled:          listener.HttpsEnabled,
			HTTPSPort:             listener.HttpsPort,
			HTTP2Enabled:          listener.Http2Enabled,
			HTTP3Enabled:          listener.Http3Enabled,
			TLSMinVersion:         string(listener.TlsMinVersion),
			HSTSEnabled:           listener.HstsEnabled,
			HSTSMaxAge:            listener.HstsMaxAge,
			HSTSIncludeSubdomains: listener.HstsIncludeSubdomains,
			HSTSPreload:           listener.HstsPreload,
			OCSPStaplingEnabled:   listener.OcspStaplingEnabled,
		},
	}
	config.OriginPolicy, err = edgeprotocol.ParseOriginPolicy(pool.Governance)
	if err != nil {
		return edgeprotocol.SiteConfig{}, nil, fmt.Errorf("origin pool %s: %w", pool.Id, err)
	}
	// Governance stores the mTLS client key sealed; fan-out needs plaintext.
	if err = s.configSecrets.UnsealOriginPolicySecrets(pool.ClusterId, pool.Id, &config.OriginPolicy); err != nil {
		return edgeprotocol.SiteConfig{}, nil, fmt.Errorf("origin pool %s: %w", pool.Id, err)
	}
	for _, item := range domains {
		config.Domains = append(config.Domains, item.Hostname)
	}
	for _, item := range backends {
		origin, originErr := originConfig(site.Id, item)
		if originErr != nil {
			return config, nil, originErr
		}
		config.Origins = append(config.Origins, origin)
	}

	links, err := db.SiteCertificate.Query().
		Where(query.SiteCertificate.SiteId.Equals(site.Id)).
		Do(ctx)
	if err != nil {
		return config, nil, err
	}
	attachedCertificates := make([]model.Certificate, 0, len(links))
	for _, link := range links {
		certificate, certErr := db.Certificate.FindUnique(ctx, query.Certificate.Id.Equals(link.CertificateId))
		if certErr != nil {
			return config, nil, certErr
		}
		attachedCertificates = append(attachedCertificates, *certificate)
	}
	now := time.Now().UTC()
	certResult, err := resolveSiteCertificates(
		site.Id, site.ClusterId, config.Domains, attachedCertificates, now, opts,
		func(certificate *model.Certificate) (string, error) {
			return certmanager.DecryptPrivateKey(s.certificateCipher, certificate)
		},
	)
	if err != nil {
		return config, nil, err
	}
	config.Certificates = certResult.certificates
	if len(config.Domains) > 0 {
		challenges, challengeErr := db.ACMEChallenge.Query().Where(
			query.ACMEChallenge.ClusterId.Equals(site.ClusterId),
			query.ACMEChallenge.Type.Equals(model.ACMEChallengeTypeHTTP_01),
			query.ACMEChallenge.Status.Equals(model.ACMEChallengeStatusPRESENTED),
			query.ACMEChallenge.Domain.In(config.Domains...),
			query.ACMEChallenge.ExpiresAt.Gt(now),
		).Do(ctx)
		if challengeErr != nil {
			return config, nil, challengeErr
		}
		for _, challenge := range challenges {
			if challenge.KeyAuth != nil {
				config.ACMEChallenges = append(config.ACMEChallenges, edgeprotocol.ACMEChallengeConfig{
					Domain: challenge.Domain, Token: challenge.Token, KeyAuth: *challenge.KeyAuth,
				})
			}
		}
	}
	if config.Listener.HTTPSEnabled && len(config.Certificates) == 0 {
		message := "site configured for HTTPS has no usable certificates; serving over HTTP only"
		if certResult.revokedAttached {
			message = "site configured for HTTPS has no usable certificates after certificate revocation; serving over HTTP only"
		} else if certResult.expiredSkipped {
			message = "site configured for HTTPS has no usable certificates after skipping unavailable expired certificates; serving over HTTP only"
		}
		slog.Warn(message, "site_id", site.Id, "cluster_id", site.ClusterId)
	}
	normalizeListenerForCertificates(&config)

	clusterWAF, clusterCache, err := loadClusterPolicies(ctx, db, site.ClusterId)
	if err != nil {
		return config, nil, fmt.Errorf("load cluster policy: %w", err)
	}

	siteCache := sitepolicy.DefaultCachePolicy()
	siteWAF := sitepolicy.DefaultWAFPolicy()
	siteHasCache := false
	siteHasWAF := false
	if site.PolicyId != nil {
		stored, findErr := db.Policy.FindUnique(ctx, query.Policy.Id.Equals(*site.PolicyId))
		if findErr != nil {
			return config, nil, findErr
		}
		if !isEmptyJSONPolicy(stored.CacheJson) {
			siteCache = sitepolicy.CachePolicy{}
			if err = json.Unmarshal(stored.CacheJson, &siteCache); err != nil {
				return config, nil, fmt.Errorf("decode cache policy: %w", err)
			}
			siteHasCache = true
		}
		if !isEmptyJSONPolicy(stored.CompressionJson) {
			if err = json.Unmarshal(stored.CompressionJson, &config.Compression); err != nil {
				return config, nil, fmt.Errorf("decode compression policy: %w", err)
			}
		}
		if !isEmptyJSONPolicy(stored.DeliveryJson) {
			if err = json.Unmarshal(stored.DeliveryJson, &config.Delivery); err != nil {
				return config, nil, fmt.Errorf("decode delivery policy: %w", err)
			}
		}
		if !isEmptyJSONPolicy(stored.WafJson) {
			siteWAF = sitepolicy.WAFPolicy{}
			if err = json.Unmarshal(stored.WafJson, &siteWAF); err != nil {
				return config, nil, fmt.Errorf("decode WAF policy: %w", err)
			}
			siteHasWAF = true
		}
	}

	mergedCache, err := sitepolicy.MergeCachePolicies(clusterCache, siteCache)
	if err != nil {
		return config, nil, fmt.Errorf("merge cache policy: %w", err)
	}
	if siteHasCache || len(mergedCache.Rules) > 0 {
		encodedCache, encodeErr := encodePolicyMap(mergedCache)
		if encodeErr != nil {
			return config, nil, fmt.Errorf("encode cache policy: %w", encodeErr)
		}
		config.Cache = encodedCache
	}

	mergedWAF, err := sitepolicy.MergeWAFPolicies(clusterWAF, siteWAF, siteHasWAF)
	if err != nil {
		return config, nil, fmt.Errorf("merge WAF policy: %w", err)
	}
	if siteHasWAF || mergedWAF.Enabled || len(mergedWAF.RuleSets) > 0 {
		encodedWAF, encodeErr := encodePolicyMap(mergedWAF)
		if encodeErr != nil {
			return config, nil, fmt.Errorf("encode WAF policy: %w", encodeErr)
		}
		encodedWAF["challenge_secret"] = wafChallengeSecret(s.derivationCipher, site.Id)
		config.WAF = encodedWAF
	}

	nodes, err := db.Node.Query().
		Where(
			query.Node.ClusterId.Equals(site.ClusterId),
			query.Node.Status.Equals(model.NodeStatusONLINE),
		).
		Do(ctx)
	if err != nil {
		return config, nil, err
	}

	targets := make([]target, 0, len(nodes))
	for _, n := range nodes {
		credential, credentialErr := optionalRow(db.NodeCredential.FindUnique(ctx, query.NodeCredential.NodeId.Equals(n.Id)))
		if credentialErr != nil {
			return config, nil, errors.New("node " + n.Id + " has no management credential")
		}
		if credential == nil || credential.RevokedAt != nil {
			continue
		}
		targets = append(targets, target{NodeID: n.Id})
	}
	if len(targets) == 0 {
		return config, nil, errors.New("cluster has no publishable nodes")
	}
	return config, targets, nil
}

func originConfig(siteID string, backend model.OriginBackend) (edgeprotocol.OriginConfig, error) {
	hostHeader, err := siteconfig.NormalizeHostHeader(value(backend.HostHeader))
	if err != nil {
		return edgeprotocol.OriginConfig{}, fmt.Errorf("site %s origin backend %s: %w", siteID, backend.Id, err)
	}
	return edgeprotocol.OriginConfig{
		Protocol:   strings.ToLower(string(backend.Protocol)),
		Address:    backend.Address,
		HostHeader: hostHeader,
		Weight:     backend.Weight,
		Priority:   backend.Priority,
	}, nil
}

func wafChallengeSecret(cipher *node.CredentialCipher, siteID string) string {
	return base64.RawURLEncoding.EncodeToString(
		cipher.Derive("goveto-edge/waf-challenge/v2\x00" + siteID),
	)
}

func resolveSiteCertificates(
	siteID, clusterID string,
	siteDomains []string,
	certificates []model.Certificate,
	now time.Time,
	opts publishBuildOptions,
	decrypt func(*model.Certificate) (string, error),
) (resolvedSiteCertificates, error) {
	var result resolvedSiteCertificates
	valid := make([]edgeprotocol.CertificateConfig, 0, len(certificates))
	var expiredFallback []*model.Certificate
	var sans []string

	for index := range certificates {
		certificate := &certificates[index]
		if certificate.RevokedAt != nil || certificate.Status == model.CertificateStatusREVOKED {
			result.revokedAttached = true
			continue
		}
		hasPEM := certificate.CertPem != nil && strings.TrimSpace(*certificate.CertPem) != ""
		expired := certificate.ExpiresAt == nil || !now.Before(*certificate.ExpiresAt)
		if !hasPEM || expired {
			if !opts.allowExpiredCertificates {
				return result, fmt.Errorf("certificate %s is unavailable or expired", certificate.Id)
			}
			if !hasPEM {
				result.expiredSkipped = true
				continue
			}
			expiredFallback = append(expiredFallback, certificate)
			continue
		}
		certificateDomains, err := certmanager.DecodeDomains(certificate.DomainsJson)
		if err != nil {
			return result, err
		}
		sans = append(sans, certificateDomains...)
		privateKey, err := decrypt(certificate)
		if err != nil {
			return result, err
		}
		valid = append(valid, edgeprotocol.CertificateConfig{
			CertificatePEM: *certificate.CertPem,
			PrivateKeyPEM:  privateKey,
		})
	}

	if len(valid) > 0 && certmanager.CoversDomains(sans, siteDomains) == nil {
		result.certificates = valid
		return result, nil
	}
	// During HTTP-01 renewal retain expired keypairs only for names that
	// are not already covered by a valid certificate.
	for _, certificate := range expiredFallback {
		names, err := certmanager.DecodeDomains(certificate.DomainsJson)
		if err != nil || !fillsCoverageGap(names, sans, siteDomains) {
			result.expiredSkipped = true
			continue
		}
		material, ok := loadExpiredFallbackCertificate(siteID, clusterID, certificate, decrypt)
		if !ok {
			result.expiredSkipped = true
			continue
		}
		valid = append(valid, material)
		sans = append(sans, names...)
	}
	if len(valid) == 0 {
		return result, nil
	}
	if err := certmanager.CoversDomains(sans, siteDomains); err != nil {
		// Removing a revoked key must not be blocked by the gap it leaves.
		if result.revokedAttached {
			slog.Warn("remaining certificates provide partial coverage after revocation", "site_id", siteID, "error", err)
			result.certificates = valid
			return result, nil
		}
		if opts.allowExpiredCertificates {
			result.expiredSkipped = true
			return result, nil
		}
		return result, err
	}
	result.certificates = valid
	if len(expiredFallback) > 0 {
		result.expiredRetained = true
		slog.Warn(
			"retaining expired certificate during ACME challenge publish to preserve HTTPS listener policy",
			"site_id", siteID, "cluster_id", clusterID,
		)
	}
	return result, nil
}

func fillsCoverageGap(candidate, covered, domains []string) bool {
	for _, domain := range domains {
		if !certmanager.CoversDomain(covered, domain) && certmanager.CoversDomain(candidate, domain) {
			return true
		}
	}
	return false
}

func loadExpiredFallbackCertificate(
	siteID, clusterID string,
	certificate *model.Certificate,
	decrypt func(*model.Certificate) (string, error),
) (edgeprotocol.CertificateConfig, bool) {
	privateKey, err := decrypt(certificate)
	if err != nil {
		slog.Warn("skipping expired certificate whose private key could not be decrypted during ACME challenge publish",
			"site_id", siteID, "cluster_id", clusterID, "certificate_id", certificate.Id, "error", err)
		return edgeprotocol.CertificateConfig{}, false
	}
	if _, err = tls.X509KeyPair([]byte(*certificate.CertPem), []byte(privateKey)); err != nil {
		slog.Warn("skipping expired certificate with invalid keypair during ACME challenge publish",
			"site_id", siteID, "cluster_id", clusterID, "certificate_id", certificate.Id, "error", err)
		return edgeprotocol.CertificateConfig{}, false
	}
	return edgeprotocol.CertificateConfig{
		CertificatePEM: *certificate.CertPem,
		PrivateKeyPEM:  privateKey,
	}, true
}

// Sites can be created without a certificate. Keep those sites reachable over
// HTTP instead of sending an invalid HTTPS configuration that the agent rejects.
func normalizeListenerForCertificates(config *edgeprotocol.SiteConfig) {
	if len(config.Certificates) > 0 || !config.Listener.HTTPSEnabled {
		return
	}
	config.Listener.HTTPEnabled = true
	config.Listener.RedirectHTTPToHTTPS = false
	config.Listener.HTTPSEnabled = false
	config.Listener.HTTP2Enabled = false
	config.Listener.HTTP3Enabled = false
	config.Listener.HSTSEnabled = false
	config.Listener.HSTSIncludeSubdomains = false
	config.Listener.HSTSPreload = false
	config.Listener.OCSPStaplingEnabled = false
}

func value(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func loadClusterPolicies(ctx context.Context, db *client.Client, clusterID string) (sitepolicy.WAFPolicy, sitepolicy.ClusterCachePolicy, error) {
	waf := sitepolicy.DefaultClusterWAFPolicy()
	cache := sitepolicy.DefaultClusterCachePolicy()
	stored, err := optionalRow(db.ClusterPolicy.FindUnique(ctx, query.ClusterPolicy.ClusterId.Equals(clusterID)))
	if err != nil || stored == nil {
		return waf, cache, err
	}
	if !isEmptyJSONPolicy(stored.WafJson) {
		waf = sitepolicy.WAFPolicy{}
		if err = json.Unmarshal(stored.WafJson, &waf); err != nil {
			return waf, cache, fmt.Errorf("decode cluster WAF policy: %w", err)
		}
	}
	if !isEmptyJSONPolicy(stored.CacheJson) {
		cache = sitepolicy.DefaultClusterCachePolicy()
		if err = json.Unmarshal(stored.CacheJson, &cache); err != nil {
			return waf, cache, fmt.Errorf("decode cluster cache policy: %w", err)
		}
	}
	return waf, cache, nil
}

func isEmptyJSONPolicy(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "{}" || trimmed == "null"
}

func encodePolicyMap(value any) (map[string]any, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err = json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return out, nil
}
