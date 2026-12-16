package certmanager

import (
	"context"
	"errors"
	"testing"

	"goveto-edge/internal/storage/gen/model"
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
