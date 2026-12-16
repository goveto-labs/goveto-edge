// Package publish registers site publication endpoints.
package publish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/auth"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/publisher"
	"goveto-edge/internal/rbac"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

func Register(e *echo.Echo, db *client.Client, service *publisher.Service) {
	read := clusteraccess.RequirePermission(db, rbac.PermissionClusterRead)
	publish := clusteraccess.RequirePermission(db, rbac.PermissionPublish)
	e.GET("/api/v1/clusters/:cluster_id/publish/status", clusterStatus(db), auth.RequireAuth, read)
	e.GET("/api/v1/clusters/:cluster_id/publish/events", clusterEvents(db), auth.RequireAuth, read)
	e.POST("/api/v1/clusters/:cluster_id/sites/:site_id/publish", enqueue(db, service), auth.RequireAuth, publish)
	e.GET("/api/v1/clusters/:cluster_id/sites/:site_id/publish/:job_id", getJob(db), auth.RequireAuth, read)
	e.GET("/api/v1/clusters/:cluster_id/sites/:site_id/publish", listJobs(db), auth.RequireAuth, read)
}

type clusterPublishCounts struct {
	Pending int64 `db:"pending"`
	Running int64 `db:"running"`
	Failed  int64 `db:"failed"`
}
type clusterPublishStatus struct {
	State          string             `json:"state"`
	HasActiveTasks bool               `json:"has_active_tasks"`
	HasFailedTasks bool               `json:"has_failed_tasks"`
	PendingCount   int64              `json:"pending_count"`
	RunningCount   int64              `json:"running_count"`
	FailedCount    int64              `json:"failed_count"`
	RecentTasks    []types.PublishJob `json:"recent_tasks"`
}

// @summary Cluster publish status
// @description Aggregate publish job counts and recent tasks for the cluster.
// @Tags publish
func clusterStatus(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		snapshot, err := loadClusterStatus(c.Request().Context(), db, c.Param("cluster_id"))
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, snapshot)
	}
}

func loadClusterStatus(ctx context.Context, db *client.Client, clusterID string) (clusterPublishStatus, error) {
	counts, err := client.Raw[clusterPublishCounts](ctx, db, `SELECT
			COUNT(*) FILTER (WHERE pj.status = 'PENDING') AS pending,
			COUNT(*) FILTER (WHERE pj.status = 'RUNNING') AS running,
			COUNT(*) FILTER (WHERE pj.status IN ('FAILED', 'DEAD_LETTER')) AS failed
			FROM publish_jobs pj JOIN sites s ON s.id = pj.site_id WHERE s.cluster_id = $1`, clusterID)
	if err != nil {
		return clusterPublishStatus{}, err
	}

	count := clusterPublishCounts{}
	if len(counts) != 0 {
		count = counts[0]
	}

	jobs, err := client.Raw[model.PublishJob](ctx, db, `SELECT pj.id, pj.site_id, pj.version, pj.targets,
			pj.status, pj.attempts, pj.max_attempts, pj.next_attempt_at, pj.lease_owner,
			pj.lease_until, pj.heartbeat_at, pj.cancel_requested_at, pj.error,
			pj.result_json, pj.created_at, pj.updated_at
			FROM publish_jobs pj JOIN sites s ON s.id = pj.site_id
			WHERE s.cluster_id = $1 ORDER BY pj.created_at DESC LIMIT 50`, clusterID)
	if err != nil {
		return clusterPublishStatus{}, err
	}

	recent := make([]types.PublishJob, 0, len(jobs))
	for i := range jobs {
		recent = append(recent, types.NewPublishJob(&jobs[i]))
	}

	active := count.Pending+count.Running > 0
	state := classifyClusterState(active, count.Failed > 0)

	return clusterPublishStatus{State: state, HasActiveTasks: active, HasFailedTasks: count.Failed > 0, PendingCount: count.Pending, RunningCount: count.Running, FailedCount: count.Failed, RecentTasks: recent}, nil
}

// classifyClusterState reduces the pending/running/failed counters into a
// single aggregate state. A cluster that is still syncing wins over one that
// merely has failed tasks so an operator can watch a rollback converge;
// "failed" surfaces only once every active task has settled.
func classifyClusterState(active, hasFailed bool) string {
	switch {
	case active:
		return "syncing"
	case hasFailed:
		return "failed"
	default:
		return "idle"
	}
}

// Streams for a cluster share one short-lived snapshot, including errors.
type eventSnapshot struct {
	mu          sync.Mutex
	subscribers int
	expires     time.Time
	data        []byte
	err         error
}

func (s *eventSnapshot) read(ctx context.Context, load func(context.Context) (clusterPublishStatus, error)) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.expires) {
		return s.data, s.err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	status, err := load(ctx)
	s.data, s.err = nil, err
	if err == nil {
		s.data, s.err = json.Marshal(status)
	}
	s.expires = time.Now().Add(time.Second)
	return s.data, s.err
}

// @summary Cluster publish events
// @description SSE stream of cluster publish sync status snapshots.
// @Tags publish
func clusterEvents(db *client.Client) echo.HandlerFunc {
	var mu sync.Mutex
	snapshots := make(map[string]*eventSnapshot)
	return func(c *echo.Context) error {
		id := c.Param("cluster_id")
		mu.Lock()
		shared := snapshots[id]
		if shared == nil {
			shared = &eventSnapshot{}
			snapshots[id] = shared
		}
		shared.subscribers++
		mu.Unlock()
		defer func() {
			mu.Lock()
			shared.subscribers--
			if shared.subscribers == 0 {
				delete(snapshots, id)
			}
			mu.Unlock()
		}()
		ctx := c.Request().Context()
		response := c.Response()
		response.Header().Set("Content-Type", "text/event-stream")
		response.Header().Set("Cache-Control", "no-cache, no-transform")
		response.Header().Set("Connection", "keep-alive")
		response.Header().Set("X-Accel-Buffering", "no")
		response.WriteHeader(http.StatusOK)

		_ = http.NewResponseController(response).SetWriteDeadline(time.Time{})

		poll := time.NewTicker(time.Second)
		heartbeat := time.NewTicker(15 * time.Second)
		defer poll.Stop()
		defer heartbeat.Stop()

		var previous []byte
		sendSnapshot := func() error {
			encoded, err := shared.read(ctx, func(ctx context.Context) (clusterPublishStatus, error) { return loadClusterStatus(ctx, db, id) })
			if err != nil {
				return writeSSE(response, "error", map[string]string{"error": err.Error()})
			}
			if bytes.Equal(previous, encoded) {
				return nil
			}

			previous = encoded
			return writeSSEBytes(response, "sync_status", encoded)
		}

		if err := sendSnapshot(); err != nil {
			return nil
		}

		for {
			select {
			case <-ctx.Done():
				return nil
			case <-poll.C:
				if err := sendSnapshot(); err != nil {
					return nil
				}
			case <-heartbeat.C:
				if _, err := fmt.Fprint(response, ": heartbeat\n\n"); err != nil {
					return nil
				}
				_ = http.NewResponseController(response).Flush()
			}
		}
	}
}

func writeSSE(response http.ResponseWriter, event string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return writeSSEBytes(response, event, data)
}

func writeSSEBytes(response http.ResponseWriter, event string, data []byte) error {
	if _, err := fmt.Fprintf(response, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return err
	}
	return http.NewResponseController(response).Flush()
}

// @summary Enqueue publish
// @description Enqueue a site configuration publish job.
// @Tags publish
func enqueue(db *client.Client, service *publisher.Service) echo.HandlerFunc {
	return func(c *echo.Context) error {
		site, err := storage.Optional(db.Site.FindUnique(c.Request().Context(), query.Site.Id.Equals(c.Param("site_id"))))
		if err != nil {
			return err
		}
		if site == nil || site.ClusterId != c.Param("cluster_id") {
			return echo.NewHTTPError(http.StatusNotFound, "site not found")
		}

		idempotencyKey := strings.TrimSpace(c.Request().Header.Get("Idempotency-Key"))
		if err = jobqueue.ValidateIdempotencyKey(idempotencyKey); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		result, err := service.EnqueueIdempotentDetailed(c.Request().Context(), site.Id, idempotencyKey)
		if err != nil {
			if errors.Is(err, jobqueue.ErrIdempotencyConflict) {
				return echo.NewHTTPError(http.StatusConflict, err.Error())
			}
			return err
		}
		response := types.NewPublishJob(result.Job, string(result.Mode))
		audit.SetChange(c, map[string]any{"site_id": site.Id, "version": site.Version}, response)
		status := http.StatusAccepted
		if result.Mode == publisher.EnqueueCurrentReused {
			status = http.StatusOK
		}
		return types.JSON(c, status, response)
	}
}

// @summary Get publish job
// @description Get a single site publish job by id.
// @Tags publish
func getJob(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		site, err := storage.Optional(db.Site.FindUnique(ctx, query.Site.Id.Equals(c.Param("site_id"))))
		if err != nil {
			return err
		}
		if err = requireSiteInCluster(site, c.Param("cluster_id")); err != nil {
			return err
		}

		job, err := storage.Optional(db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(c.Param("job_id"))))
		if err != nil {
			return err
		}
		if err = requirePublishJobInSite(job, site.Id); err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, types.NewPublishJob(job))
	}
}

// @summary List publish jobs
// @description List recent publish jobs for a site.
// @Tags publish
func listJobs(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		site, err := storage.Optional(db.Site.FindUnique(ctx, query.Site.Id.Equals(c.Param("site_id"))))
		if err != nil {
			return err
		}
		if err = requireSiteInCluster(site, c.Param("cluster_id")); err != nil {
			return err
		}

		jobs, err := db.PublishJob.Query().
			Where(query.PublishJob.SiteId.Equals(site.Id)).
			OrderBy(query.PublishJob.CreatedAt.Desc()).
			Take(50).
			Do(ctx)
		if err != nil {
			return err
		}

		result := make([]types.PublishJob, 0, len(jobs))
		for i := range jobs {
			result = append(result, types.NewPublishJob(&jobs[i]))
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

func requireSiteInCluster(site *model.Site, clusterID string) error {
	if site == nil || site.ClusterId != clusterID {
		return echo.NewHTTPError(http.StatusNotFound, "site not found")
	}
	return nil
}

func requirePublishJobInSite(job *model.PublishJob, siteID string) error {
	if job == nil || job.SiteId != siteID {
		return echo.NewHTTPError(http.StatusNotFound, "publish job not found")
	}
	return nil
}
