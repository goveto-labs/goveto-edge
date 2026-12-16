package purge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type taskDispatcher interface {
	Dispatch(ctx context.Context, nodeID, kind string, payload, result any) error
}

type Service struct {
	db          *client.Client
	dispatcher  taskDispatcher
	jobs        *jobqueue.Manager
	concurrency int
}

var (
	ErrInvalidRequest   = errors.New("invalid purge request")
	ErrNoPurgeableNodes = errors.New("cluster has no online purgeable nodes")
)

func New(db *client.Client, gateway *edgecontrol.Gateway) *Service {
	var dispatcher taskDispatcher
	if gateway != nil {
		dispatcher = gateway
	}
	return &Service{db: db, dispatcher: dispatcher, jobs: jobqueue.New(db), concurrency: 8}
}

func (s *Service) Enqueue(ctx context.Context, siteID string, purgeType model.PurgeType, value *string) (*model.PurgeJob, error) {
	return s.EnqueueIdempotent(ctx, siteID, purgeType, value, "")
}

func (s *Service) EnqueueIdempotent(ctx context.Context, siteID string, purgeType model.PurgeType, value *string, idempotencyKey string) (*model.PurgeJob, error) {
	if err := jobqueue.ValidateIdempotencyKey(idempotencyKey); err != nil {
		return nil, err
	}
	request := edgeprotocol.PurgeRequest{SiteID: siteID, Type: string(purgeType)}
	if value != nil {
		request.Values = []string{*value}
	}
	if err := request.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}

	var job *model.PurgeJob
	err := s.db.Tx(ctx, func(tx *client.Client) error {
		if idempotencyKey != "" {
			if _, err := tx.RawExec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", "purge:"+idempotencyKey); err != nil {
				return err
			}
			existing, err := storage.Optional(tx.PurgeJob.Query().Where(query.PurgeJob.IdempotencyKey.Equals(&idempotencyKey)).First(ctx))
			if err != nil {
				return err
			}
			if existing != nil {
				if existing.SiteId != siteID || existing.Type != purgeType || !sameString(existing.Value, value) {
					return fmt.Errorf("%w: key is already used by another purge request", jobqueue.ErrIdempotencyConflict)
				}
				job = existing
				return nil
			}
		}
		sets := []query.PurgeJobSetClause{
			query.PurgeJob.SiteId.Set(siteID), query.PurgeJob.Type.Set(purgeType),
			query.PurgeJob.Status.Set(model.JobStatusPENDING),
		}
		if value != nil {
			sets = append(sets, query.PurgeJob.Value.Set(*value))
		}
		if idempotencyKey != "" {
			sets = append(sets, query.PurgeJob.IdempotencyKey.Set(idempotencyKey))
		}
		var err error
		job, err = tx.PurgeJob.Create().Set(sets...).Do(ctx)
		return err
	})
	return job, err
}

func sameString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runOne(ctx)
		}
	}
}

func (s *Service) runOne(ctx context.Context) {
	_, err := s.jobs.RunOne(ctx, jobqueue.Purge, 10*time.Minute, func(runCtx context.Context, lease jobqueue.Lease) jobqueue.Outcome {
		job, loadErr := storage.Optional(s.db.PurgeJob.FindUnique(runCtx, query.PurgeJob.Id.Equals(lease.ID)))
		if loadErr != nil || job == nil {
			if loadErr == nil {
				loadErr = errors.New("purge job not found")
			}
			return jobqueue.Outcome{Err: loadErr, Retryable: true}
		}
		return s.execute(runCtx, job)
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Warn("purge job worker", "error", err)
	}
}

type target struct{ NodeID string }
type Result struct {
	NodeID  string `json:"node_id"`
	Success bool   `json:"success"`
	Objects int    `json:"objects"`
	Error   string `json:"error,omitempty"`
}

type jobResultPayload struct {
	Results []Result `json:"results"`
}

func priorSucceededResults(raw *json.RawMessage) ([]string, map[string]Result) {
	if raw == nil || len(*raw) == 0 {
		return nil, nil
	}
	var payload jobResultPayload
	if err := json.Unmarshal(*raw, &payload); err != nil {
		return nil, nil
	}
	var order []string
	succeeded := make(map[string]Result)
	for _, item := range payload.Results {
		if !item.Success || item.NodeID == "" {
			continue
		}
		if _, exists := succeeded[item.NodeID]; !exists {
			order = append(order, item.NodeID)
		}
		succeeded[item.NodeID] = item
	}
	return order, succeeded
}

func priorOutcomeResult(order []string, succeeded map[string]Result) any {
	if len(order) == 0 {
		return nil
	}
	results := make([]Result, 0, len(order))
	for _, nodeID := range order {
		results = append(results, succeeded[nodeID])
	}
	return map[string]any{"results": results}
}

func (s *Service) execute(ctx context.Context, job *model.PurgeJob) jobqueue.Outcome {
	priorOrder, priorSucceeded := priorSucceededResults(job.ResultJson)
	priorResult := priorOutcomeResult(priorOrder, priorSucceeded)

	site, err := storage.Optional(s.db.Site.FindUnique(ctx, query.Site.Id.Equals(job.SiteId)))
	if err != nil {
		return jobqueue.Outcome{Result: priorResult, Err: err, Retryable: true}
	}
	if site == nil {
		return jobqueue.Outcome{Result: priorResult, Err: errors.New("site not found")}
	}

	targets, err := s.targets(ctx, site.ClusterId)
	if err != nil {
		return jobqueue.Outcome{Result: priorResult, Err: err, Retryable: true}
	}
	if len(targets) == 0 {
		return jobqueue.Outcome{Result: priorResult, Err: ErrNoPurgeableNodes, Retryable: true}
	}

	request := edgeprotocol.PurgeRequest{SiteID: site.Id, Type: string(job.Type)}
	if job.Value != nil {
		request.Values = []string{*job.Value}
	}

	type pendingTarget struct {
		index  int
		nodeID string
	}
	results := make([]Result, len(targets))
	included := make(map[string]struct{}, len(targets))
	pending := make([]pendingTarget, 0, len(targets))
	for i, item := range targets {
		included[item.NodeID] = struct{}{}
		if previous, ok := priorSucceeded[item.NodeID]; ok {
			results[i] = previous
			continue
		}
		pending = append(pending, pendingTarget{index: i, nodeID: item.NodeID})
	}
	for _, nodeID := range priorOrder {
		if _, exists := included[nodeID]; !exists {
			results = append(results, priorSucceeded[nodeID])
		}
	}

	if len(pending) > 0 {
		if s.dispatcher == nil {
			return jobqueue.Outcome{Result: priorResult, Err: errors.New("edge gateway is unavailable"), Retryable: true}
		}
		concurrency := s.concurrency
		if concurrency <= 0 {
			concurrency = 1
		}
		semaphore := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		for _, item := range pending {
			item := item
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := ctx.Err(); err != nil {
					results[item.index] = Result{NodeID: item.nodeID, Error: err.Error()}
					return
				}
				select {
				case semaphore <- struct{}{}:
					defer func() { <-semaphore }()
				case <-ctx.Done():
					results[item.index] = Result{NodeID: item.nodeID, Error: ctx.Err().Error()}
					return
				}

				dispatchCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
				var purgeResult edgeprotocol.PurgeResult
				err := s.dispatcher.Dispatch(dispatchCtx, item.nodeID, edgeprotocol.TaskPurgeSite, request, &purgeResult)
				results[item.index] = Result{NodeID: item.nodeID, Success: err == nil, Objects: purgeResult.Objects}
				if err != nil {
					results[item.index].Error = err.Error()
				}
			}()
		}
		wg.Wait()
	}

	for _, result := range results {
		if !result.Success {
			return jobqueue.Outcome{Result: map[string]any{"results": results}, Err: errors.New("one or more nodes failed cache invalidation"), Retryable: true}
		}
	}
	return jobqueue.Outcome{Result: map[string]any{"results": results}}
}

func (s *Service) targets(ctx context.Context, clusterID string) ([]target, error) {
	nodes, err := s.db.Node.Query().
		Where(
			query.Node.ClusterId.Equals(clusterID),
			query.Node.Status.Equals(model.NodeStatusONLINE),
		).
		Do(ctx)
	if err != nil {
		return nil, err
	}

	result := make([]target, 0, len(nodes))
	for _, n := range nodes {
		if n.Status != model.NodeStatusONLINE {
			continue
		}

		credential, err := storage.Optional(s.db.NodeCredential.FindUnique(ctx, query.NodeCredential.NodeId.Equals(n.Id)))
		if err != nil {
			return nil, err
		}
		if credential == nil || credential.RevokedAt != nil {
			continue
		}
		result = append(result, target{NodeID: n.Id})
	}

	return result, nil
}
