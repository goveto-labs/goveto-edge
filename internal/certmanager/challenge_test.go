package certmanager

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"goveto-edge/internal/jobqueue"
	"goveto-edge/internal/node"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
	"goveto-edge/internal/testutil"
)

type stubChallengePublisher struct {
	enqueueCalls     []string
	acmeEnqueueCalls []string
	enqueueErr       error
	acmeEnqueueErr   error
}

func (p *stubChallengePublisher) Enqueue(_ context.Context, siteID string) (*model.PublishJob, error) {
	p.enqueueCalls = append(p.enqueueCalls, siteID)
	if p.enqueueErr != nil {
		return nil, p.enqueueErr
	}
	return &model.PublishJob{Id: "job-" + siteID}, nil
}

func (p *stubChallengePublisher) EnqueueACMEChallenge(_ context.Context, siteID string) (*model.PublishJob, error) {
	p.acmeEnqueueCalls = append(p.acmeEnqueueCalls, siteID)
	if p.acmeEnqueueErr != nil {
		return nil, p.acmeEnqueueErr
	}
	return &model.PublishJob{Id: "acme-job-" + siteID}, nil
}

func TestEnqueueHTTPChallengeSitesUsesACMEChallengePublish(t *testing.T) {
	pub := &stubChallengePublisher{
		enqueueErr: errors.New("certificate cert-1 is unavailable or expired"),
	}
	domains := []model.SiteDomain{
		{SiteId: "site-1", Hostname: "expired.example.test"},
		{SiteId: "site-2", Hostname: "expired.example.test"},
	}

	jobs, err := enqueueHTTPChallengeSites(context.Background(), pub, domains)
	if err != nil {
		t.Fatalf("enqueueHTTPChallengeSites failed: %v", err)
	}
	if len(pub.enqueueCalls) != 0 {
		t.Fatalf("strict Enqueue was called unexpectedly: %v", pub.enqueueCalls)
	}
	if len(pub.acmeEnqueueCalls) != 2 || pub.acmeEnqueueCalls[0] != "site-1" || pub.acmeEnqueueCalls[1] != "site-2" {
		t.Fatalf("EnqueueACMEChallenge calls = %v, want [site-1 site-2]", pub.acmeEnqueueCalls)
	}
	if len(jobs) != 2 || jobs[0] != "acme-job-site-1" || jobs[1] != "acme-job-site-2" {
		t.Fatalf("jobs = %v, want [acme-job-site-1 acme-job-site-2]", jobs)
	}
}

func TestEnqueueHTTPChallengeSitesPropagatesError(t *testing.T) {
	expectedErr := errors.New("cluster has no publishable nodes")
	pub := &stubChallengePublisher{acmeEnqueueErr: expectedErr}

	_, err := enqueueHTTPChallengeSites(context.Background(), pub, []model.SiteDomain{
		{SiteId: "site-1", Hostname: "expired.example.test"},
	})
	if !errors.Is(err, expectedErr) {
		t.Fatalf("err = %v, want %v", err, expectedErr)
	}
}

func TestCertificateReplayAndDeploymentRecovery(t *testing.T) {
	db := testutil.Database(t)
	ctx := t.Context()
	cluster := testutil.Cluster(t, db)
	cert, err := db.Certificate.Create().Set(query.Certificate.ClusterId.Set(cluster), query.Certificate.Name.Set("test"), query.Certificate.Source.Set(model.CertificateSourceACME), query.Certificate.Status.Set(model.CertificateStatusDEPLOYMENT_FAILED), query.Certificate.CertPem.Set("cert"), query.Certificate.PrivateKeyEncrypted.Set("key"), query.Certificate.ExpiresAt.Set(time.Now().Add(80*24*time.Hour))).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, nil, nil)
	s.reconcileLifecycle(ctx)
	s.reconcileLifecycle(ctx)
	jobs, err := db.CertificateJob.Query().Do(ctx)
	if err != nil || len(jobs) != 1 || jobs[0].Operation != model.CertificateOperationREPUBLISH {
		t.Fatalf("jobs=%v err=%v", jobs, err)
	}
	job := jobs[0]
	fail := func() {
		if _, err := db.CertificateJob.Update().Where(query.CertificateJob.Id.Equals(job.Id)).Set(query.CertificateJob.Status.Set(model.JobStatusFAILED)).Do(ctx); err != nil {
			t.Fatal(err)
		}
	}
	fail()
	if err = ReplayJob(ctx, db, job.Id); err != nil {
		t.Fatal(err)
	}
	fail()
	if _, err = s.EnqueueRevocation(ctx, cert.Id, 1); err != nil {
		t.Fatal(err)
	}
	if err = ReplayJob(ctx, db, job.Id); !errors.Is(err, jobqueue.ErrNotReplayable) {
		t.Fatalf("replayed during revocation: %v", err)
	}
	if err = jobqueue.New(db).Replay(ctx, jobqueue.Certificate, job.Id); !errors.Is(err, jobqueue.ErrNotReplayable) {
		t.Fatal("generic replay accepted certificate")
	}
}

type challengeTransport func(*http.Request) (*http.Response, error)

func (f challengeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestChallengeCleanupAfterRestart(t *testing.T) {
	ctx := t.Context()
	db := testutil.Database(t)
	cluster := testutil.Cluster(t, db)
	cipher, err := node.NewCredentialCipher(base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	secret, err := cipher.Encrypt(`{"api_token":"test"}`)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := db.DNSProviderConfig.Create().Set(query.DNSProviderConfig.ClusterId.Set(cluster), query.DNSProviderConfig.Provider.Set(model.DNSProviderTypeCLOUDFLARE), query.DNSProviderConfig.Zone.Set("example.test"), query.DNSProviderConfig.ZoneId.Set("zone"), query.DNSProviderConfig.CredentialsEncrypted.Set(secret)).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := db.Certificate.Create().Set(query.Certificate.ClusterId.Set(cluster), query.Certificate.Name.Set("dns"), query.Certificate.PrivateKeyEncrypted.Set("key")).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ACMEChallenge.Create().Set(query.ACMEChallenge.ClusterId.Set(cluster), query.ACMEChallenge.CertificateId.Set(cert.Id), query.ACMEChallenge.Domain.Set("example.test"), query.ACMEChallenge.Type.Set(model.ACMEChallengeTypeDNS_01), query.ACMEChallenge.Token.Set("token"), query.ACMEChallenge.DnsName.Set("_acme-challenge.example.test"), query.ACMEChallenge.DnsValue.Set("expected"), query.ACMEChallenge.ProviderRef.Set("config:"+cfg.Id), query.ACMEChallenge.ExpiresAt.Set(time.Now().Add(-time.Hour))).Do(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, cipher, nil)
	attempts := 0
	s.dnsHTTPClient = &http.Client{Transport: challengeTransport(func(req *http.Request) (*http.Response, error) {
		if req.Context().Err() != nil {
			t.Fatal("cancelled cleanup")
		}
		body := `{"success":true,"result":[{"id":"other","content":"different"},{"id":"ours","content":"expected"}]}`
		if req.Method == http.MethodDelete {
			if !strings.HasSuffix(req.URL.Path, "/ours") {
				t.Fatal("wrong TXT record")
			}
			attempts++
			if attempts == 1 {
				return nil, errors.New("temporary outage")
			}
			body = `{"success":true}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	solver := challengeSolver{service: s, certificate: cert}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := solver.CleanUp(cancelled, acme.Challenge{Type: acme.ChallengeTypeDNS01, Token: "token"}); err == nil || attempts != 1 {
		t.Fatalf("first cleanup: %v attempts=%d", err, attempts)
	}
	s.cleanupExpiredChallenges(ctx, time.Now())
	count, err := db.ACMEChallenge.Query().Count(ctx)
	if err != nil || count != 0 || attempts != 2 {
		t.Fatalf("remaining=%d attempts=%d err=%v", count, attempts, err)
	}
}
