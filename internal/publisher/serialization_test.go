package publisher

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"goveto-edge/internal/certmanager"
	"goveto-edge/internal/edgeprotocol"
	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/node"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
	"goveto-edge/internal/testutil"
)

type testDispatcher func(context.Context, string, string, any, any) error

func (d testDispatcher) Dispatch(ctx context.Context, nodeID, kind string, payload, result any) error {
	return d(ctx, nodeID, kind, payload, result)
}

func TestFirstPublishRollbackAndQueuedVersionIntegration(t *testing.T) {
	db := testutil.Database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	user, err := db.User.Create().Set(query.User.Email.Set("publisher@example.test"), query.User.Name.Set("Publisher"), query.User.PasswordHash.Set("x")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.Cluster.Create().Set(query.Cluster.CreatorId.Set(user.Id), query.Cluster.Name.Set("test")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.OriginPool.Create().Set(query.OriginPool.ClusterId.Set(cluster.Id), query.OriginPool.Name.Set("origin")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	site, err := db.Site.Create().Set(query.Site.ClusterId.Set(cluster.Id), query.Site.CreatorId.Set(user.Id), query.Site.OriginPoolId.Set(pool.Id), query.Site.Name.Set("site"), query.Site.Version.Set(0)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var targets []target
	for _, name := range []string{"one", "two", "three"} {
		n, err := db.Node.Create().Set(query.Node.ClusterId.Set(cluster.Id), query.Node.Name.Set(name)).Do(ctx)
		if err != nil {
			t.Fatal(err)
		}
		targets = append(targets, target{NodeID: n.Id})
	}
	cipher, err := node.NewCredentialCipher("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, cipher, nil)
	targetJSON, _ := json.Marshal(targets)
	createJob := func(version int64) *model.PublishJob {
		t.Helper()
		config := edgeprotocol.SiteConfig{SiteID: site.Id, Version: uint64(version), Domains: []string{"example.test"}}
		if err := db.Tx(ctx, func(tx *client.Client) error { return s.createSnapshot(ctx, tx, config) }); err != nil {
			t.Fatal(err)
		}
		job, err := db.PublishJob.Create().Set(query.PublishJob.SiteId.Set(site.Id), query.PublishJob.Version.Set(version), query.PublishJob.Targets.Set(targetJSON)).Do(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	first, queued := createJob(1), createJob(2)
	// Fail after the agent accepted compensation, while persisting its final
	// status. Recovery must resume that plan, even after another empty outcome.
	if _, err := db.RawExec(ctx, `CREATE FUNCTION fail_rollback_finalize() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.version = 3 AND NEW.status = 'ROLLED_BACK' THEN
				RAISE EXCEPTION 'injected rollback persistence failure';
			END IF;
			RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RawExec(ctx, `CREATE TRIGGER fail_rollback_finalize BEFORE UPDATE ON config_versions
		FOR EACH ROW EXECUTE FUNCTION fail_rollback_finalize()`); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var mu sync.Mutex
	versions := map[string]uint64{}
	rollbackAttempts := map[string]int{}
	s.gateway = testDispatcher(func(ctx context.Context, nodeID, kind string, payload, result any) error {
		config := payload.(edgeprotocol.SiteConfig)
		if config.Version == 1 {
			once.Do(func() { close(entered) })
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
			if nodeID == targets[1].NodeID {
				return errors.New("injected first-publish rejection")
			}
		}
		stored, err := db.ConfigVersion.Query().Where(query.ConfigVersion.SiteId.Equals(site.Id), query.ConfigVersion.Version.Equals(int64(config.Version))).First(ctx)
		if err != nil || stored == nil {
			return errors.New("snapshot was not committed before dispatch")
		}
		if config.Version == 3 && !config.Disabled {
			return errors.New("first publish rollback did not disable the site")
		}
		mu.Lock()
		defer mu.Unlock()
		if config.Version == 3 {
			rollbackAttempts[nodeID]++
			if nodeID == targets[2].NodeID && rollbackAttempts[nodeID] == 1 {
				return errors.New("temporary rollback failure")
			}
		}
		if config.Version < versions[nodeID] {
			return errors.New("older config delivered after compensation")
		}
		versions[nodeID] = config.Version
		return nil
	})
	done := make(chan jobqueue.Outcome, 1)
	go func() {
		var outcome jobqueue.Outcome
		_, err := jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, func(runCtx context.Context, lease jobqueue.Lease) jobqueue.Outcome {
			outcome = s.execute(runCtx, lease)
			return outcome
		})
		if err != nil {
			outcome = jobqueue.Outcome{Err: err, Retryable: true}
		}
		done <- outcome
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	contender := New(db, cipher, nil)
	contender.gateway = s.gateway
	claimed, err := jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, func(context.Context, jobqueue.Lease) jobqueue.Outcome {
		return jobqueue.Outcome{Err: errors.New("claimed a later version before the active publish finished")}
	})
	if err != nil || claimed {
		t.Fatalf("second replica claimed queued job: claimed=%t err=%v", claimed, err)
	}
	if outcome := contender.execute(ctx, jobqueue.Lease{ID: queued.Id}); !errors.Is(outcome.Err, jobqueue.ErrLeaseLost) {
		t.Fatalf("unleased publish dispatched: %+v", outcome)
	}
	idle, err := client.Raw[struct {
		Count int `db:"count"`
	}](ctx, db, "SELECT count(*) AS count FROM pg_stat_activity WHERE datname=current_database() AND state='idle in transaction'")
	if err != nil || len(idle) != 1 || idle[0].Count != 0 {
		t.Fatalf("open transaction during dispatch: %+v %v", idle, err)
	}
	close(release)
	var outcome jobqueue.Outcome
	select {
	case outcome = <-done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if outcome.Err == nil || !outcome.Retryable || outcome.Finalize != nil || outcome.Compensation == nil {
		t.Fatalf("first publish outcome=%+v", outcome)
	}
	recovery, err := db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(first.Id))
	if err != nil || recovery == nil || recovery.Status != model.JobStatusPENDING || recovery.CompensationJson == nil {
		t.Fatalf("persisted recovery=%+v err=%v", recovery, err)
	}
	var partial rollbackPlan
	if err := json.Unmarshal(*recovery.CompensationJson, &partial); err != nil {
		t.Fatal(err)
	}
	if pending := pendingRollbackTargets(partial); len(pending) != 1 || pending[0] != targets[2] {
		t.Fatalf("incorrect pending rollback: %+v", pending)
	}
	if _, err := db.RawExec(ctx, "UPDATE publish_jobs SET next_attempt_at=NOW() WHERE id=$1", first.Id); err != nil {
		t.Fatal(err)
	}
	// Resume on another worker. This time dispatch completes, but the
	// database trigger rejects the final snapshot write.
	claimed, err = jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, contender.execute)
	if err != nil || !claimed {
		t.Fatalf("partial rollback retry claimed=%v err=%v", claimed, err)
	}
	recovery, err = db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(first.Id))
	if err != nil || recovery.Status != model.JobStatusPENDING || recovery.Error == nil || !strings.Contains(*recovery.Error, "injected rollback persistence failure") {
		t.Fatalf("finalization failure: %+v err=%v", recovery, err)
	}
	beforeRetry, err := db.Site.FindUnique(ctx, query.Site.Id.Equals(site.Id))
	if err != nil || beforeRetry.Version != 0 {
		t.Fatalf("partial site update %+v err=%v", beforeRetry, err)
	}
	for _, v := range []int64{1, 3} {
		snapshot, err := db.ConfigVersion.Query().Where(query.ConfigVersion.SiteId.Equals(site.Id), query.ConfigVersion.Version.Equals(v)).First(ctx)
		if err != nil || snapshot.Status != model.ConfigStatusDRAFT {
			t.Fatalf("partial snapshot change: %+v err=%v", snapshot, err)
		}
	}
	makeRunnable := func() {
		t.Helper()
		if _, err := db.RawExec(ctx, "UPDATE publish_jobs SET next_attempt_at=NOW() WHERE id=$1", first.Id); err != nil {
			t.Fatal(err)
		}
	}
	makeRunnable()
	claimed, err = jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, func(context.Context, jobqueue.Lease) jobqueue.Outcome {
		return jobqueue.Outcome{Err: errors.New("injected temporary job load failure"), Retryable: true}
	})
	if err != nil || !claimed {
		t.Fatalf("recovery claim=%t err=%v", claimed, err)
	}
	retained, err := db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(first.Id))
	if err != nil || retained == nil || retained.CompensationJson == nil || !bytes.Equal(*retained.CompensationJson, *recovery.CompensationJson) {
		t.Fatalf("recovery plan lost after empty outcome: %+v err=%v", retained, err)
	}
	if _, err := db.RawExec(ctx, "DROP TRIGGER fail_rollback_finalize ON config_versions"); err != nil {
		t.Fatal(err)
	}
	makeRunnable()
	claimed, err = jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, func(runCtx context.Context, lease jobqueue.Lease) jobqueue.Outcome {
		outcome = contender.execute(runCtx, lease)
		return outcome
	})
	if err != nil || !claimed || outcome.Err == nil || outcome.Retryable {
		t.Fatalf("resumed rollback: claimed=%t outcome=%+v err=%v", claimed, outcome, err)
	}
	current, err := db.Site.FindUnique(ctx, query.Site.Id.Equals(site.Id))
	if err != nil || current.Version != 3 {
		t.Fatalf("compensated site=%+v err=%v", current, err)
	}
	rolled, err := db.NodeSiteConfigVersion.Query().Where(query.NodeSiteConfigVersion.SiteId.Equals(site.Id), query.NodeSiteConfigVersion.Version.Equals(3), query.NodeSiteConfigVersion.Status.Equals(model.ConfigStatusROLLED_BACK)).Count(ctx)
	if err != nil || rolled != 2 {
		t.Fatalf("expected two rolled back node versions, got %d err=%v", rolled, err)
	}
	rebased, err := db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(queued.Id))
	if err != nil || rebased.Version != 4 {
		t.Fatalf("queued job=%+v err=%v", rebased, err)
	}
	if replay := s.execute(ctx, jobqueue.Lease{ID: first.Id}); !errors.Is(replay.Err, jobqueue.ErrLeaseLost) {
		t.Fatal("terminal job replayed without lease")
	}
	claimed, err = jobqueue.New(db).RunOne(ctx, jobqueue.Publish, time.Minute, contender.execute)
	if err != nil || !claimed {
		t.Fatalf("queued publish: claimed=%t err=%v", claimed, err)
	}
	published, err := db.PublishJob.FindUnique(ctx, query.PublishJob.Id.Equals(queued.Id))
	if err != nil || published.Status != model.JobStatusSUCCEEDED {
		t.Fatalf("queued publish: %+v err=%v", published, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if rollbackAttempts[targets[0].NodeID] != 1 || rollbackAttempts[targets[2].NodeID] != 2 || rollbackAttempts[targets[1].NodeID] != 0 {
		t.Fatalf("duplicate or missing rollback delivery: %v", rollbackAttempts)
	}
	for _, target := range targets {
		if versions[target.NodeID] != 4 {
			t.Fatalf("node version=%d", versions[target.NodeID])
		}
	}
}

func TestEnqueueACMEChallengeAllowsExpiredCertificatePresentAndCleanupIntegration(t *testing.T) {
	db := testutil.Database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	user, err := db.User.Create().Set(query.User.Email.Set("acme-pub@example.test"), query.User.Name.Set("ACME"), query.User.PasswordHash.Set("x")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := db.Cluster.Create().Set(query.Cluster.CreatorId.Set(user.Id), query.Cluster.Name.Set("acme-test")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.OriginPool.Create().Set(query.OriginPool.ClusterId.Set(cluster.Id), query.OriginPool.Name.Set("origin")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.OriginBackend.Create().Set(
		query.OriginBackend.OriginPoolId.Set(pool.Id),
		query.OriginBackend.Protocol.Set(model.OriginProtocolHTTP),
		query.OriginBackend.Address.Set("origin.example.test:80"),
	).Do(ctx); err != nil {
		t.Fatal(err)
	}
	site, err := db.Site.Create().Set(
		query.Site.ClusterId.Set(cluster.Id),
		query.Site.CreatorId.Set(user.Id),
		query.Site.OriginPoolId.Set(pool.Id),
		query.Site.Name.Set("acme-site"),
		query.Site.Version.Set(1),
	).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SiteDomain.Create().Set(query.SiteDomain.SiteId.Set(site.Id), query.SiteDomain.Hostname.Set("renew.example.test")).Do(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.SiteListenerConfig.Create().Set(
		query.SiteListenerConfig.SiteId.Set(site.Id),
		query.SiteListenerConfig.HttpEnabled.Set(true),
		query.SiteListenerConfig.HttpPort.Set(80),
		query.SiteListenerConfig.RedirectHttpToHttps.Set(true),
		query.SiteListenerConfig.HttpsEnabled.Set(true),
		query.SiteListenerConfig.HttpsPort.Set(443),
	).Do(ctx); err != nil {
		t.Fatal(err)
	}
	n, err := db.Node.Create().Set(query.Node.ClusterId.Set(cluster.Id), query.Node.Name.Set("edge-1"), query.Node.Status.Set(model.NodeStatusONLINE)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.NodeCredential.Create().Set(
		query.NodeCredential.NodeId.Set(n.Id),
		query.NodeCredential.CertificateSerial.Set("serial-1"),
		query.NodeCredential.CertificateNotAfter.Set(time.Now().UTC().Add(24*time.Hour)),
	).Do(ctx); err != nil {
		t.Fatal(err)
	}

	cipher, err := node.NewCredentialCipher("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	expiredNotBefore := now.Add(-48 * time.Hour)
	expiredAt := now.Add(-time.Hour)
	certPEM, keyPEM := testSelfSignedCertPEM(t, []string{"renew.example.test"}, expiredNotBefore, expiredAt)
	encryptedKey, err := certmanager.EncryptPrivateKey(cipher, cluster.Id, "cert-expired-1", keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := db.Certificate.Create().Set(
		query.Certificate.Id.Set("cert-expired-1"),
		query.Certificate.ClusterId.Set(cluster.Id),
		query.Certificate.Name.Set("renew-cert"),
		query.Certificate.Source.Set(model.CertificateSourceACME),
		query.Certificate.Status.Set(model.CertificateStatusEXPIRED),
		query.Certificate.CertPem.Set(certPEM),
		query.Certificate.PrivateKeyEncrypted.Set(encryptedKey),
		query.Certificate.DomainsJson.Set(certmanager.EncodeDomains([]string{"renew.example.test"})),
		query.Certificate.NotBefore.Set(expiredNotBefore),
		query.Certificate.ExpiresAt.Set(expiredAt),
	).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.SiteCertificate.Create().Set(query.SiteCertificate.SiteId.Set(site.Id), query.SiteCertificate.CertificateId.Set(cert.Id)).Do(ctx); err != nil {
		t.Fatal(err)
	}

	s := New(db, cipher, nil)
	if _, err = s.Enqueue(ctx, site.Id); err == nil {
		t.Fatal("normal Enqueue should still reject expired bound certificate")
	}

	challenge, err := db.ACMEChallenge.Create().Set(
		query.ACMEChallenge.CertificateId.Set(cert.Id),
		query.ACMEChallenge.ClusterId.Set(cluster.Id),
		query.ACMEChallenge.Type.Set(model.ACMEChallengeTypeHTTP_01),
		query.ACMEChallenge.Status.Set(model.ACMEChallengeStatusPRESENTED),
		query.ACMEChallenge.Domain.Set("renew.example.test"),
		query.ACMEChallenge.Token.Set("tok-renew"),
		query.ACMEChallenge.KeyAuth.Set("tok-renew.key"),
		query.ACMEChallenge.ExpiresAt.Set(now.Add(30*time.Minute)),
	).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}

	presentJob, err := s.EnqueueACMEChallenge(ctx, site.Id)
	if err != nil {
		t.Fatalf("EnqueueACMEChallenge during Present failed: %v", err)
	}
	presentVersion, err := db.ConfigVersion.Query().Where(
		query.ConfigVersion.SiteId.Equals(site.Id),
		query.ConfigVersion.Version.Equals(presentJob.Version),
	).First(ctx)
	if err != nil {
		t.Fatal(err)
	}
	presentConfig, err := s.decodeStoredConfig(presentVersion.ConfigJson)
	if err != nil {
		t.Fatal(err)
	}
	if len(presentConfig.ACMEChallenges) != 1 || presentConfig.ACMEChallenges[0].Token != "tok-renew" {
		t.Fatalf("ACME challenge missing from published config: %+v", presentConfig.ACMEChallenges)
	}
	if !presentConfig.Listener.HTTPSEnabled || !presentConfig.Listener.RedirectHTTPToHTTPS || len(presentConfig.Certificates) != 1 {
		t.Fatalf("HTTPS listener policy was not preserved: listener=%+v certs=%d", presentConfig.Listener, len(presentConfig.Certificates))
	}

	if _, err = db.ACMEChallenge.Delete().Where(query.ACMEChallenge.Id.Equals(challenge.Id)).DoMany(ctx); err != nil {
		t.Fatal(err)
	}
	cleanupJob, err := s.EnqueueACMEChallenge(ctx, site.Id)
	if err != nil {
		t.Fatalf("EnqueueACMEChallenge during CleanUp with expired cert failed: %v", err)
	}
	cleanupVersion, err := db.ConfigVersion.Query().Where(
		query.ConfigVersion.SiteId.Equals(site.Id),
		query.ConfigVersion.Version.Equals(cleanupJob.Version),
	).First(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cleanupConfig, err := s.decodeStoredConfig(cleanupVersion.ConfigJson)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleanupConfig.ACMEChallenges) != 0 {
		t.Fatalf("stale ACME challenges remained after cleanup: %+v", cleanupConfig.ACMEChallenges)
	}
}
