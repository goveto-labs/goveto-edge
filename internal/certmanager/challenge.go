package certmanager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/mholt/acmez/v3/acme"

	"goveto-edge/internal/dnsprovider"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type challengeState struct {
	PublishJobs []string
	DNSRecord   *dnsprovider.Record
	DNSProvider dnsprovider.Provider
}

type challengeSolver struct {
	service     *Service
	certificate *model.Certificate
}

func (s *challengeSolver) Present(ctx context.Context, challenge acme.Challenge) error {
	domain := strings.TrimPrefix(strings.ToLower(challenge.Identifier.Value), "*.")
	expiresAt := time.Now().UTC().Add(30 * time.Minute)
	state := challengeState{}
	if challenge.Type == acme.ChallengeTypeDNS01 {
		provider, config, err := s.service.dnsProviderForDomain(ctx, s.certificate.ClusterId, domain)
		if err != nil {
			return err
		}
		record := dnsprovider.Record{Hostname: strings.TrimSuffix(challenge.DNS01TXTRecordName(), "."), Type: model.DNSRecordTypeTXT, Value: challenge.DNS01KeyAuthorization(), Line: "default", TTL: 60}
		id, err := provider.Upsert(ctx, record)
		if err != nil {
			return fmt.Errorf("present DNS-01 challenge for zone %s: %w", config.Zone, err)
		}
		record.ID = id
		state.DNSRecord = &record
		state.DNSProvider = provider
		_, err = s.service.db.ACMEChallenge.Create().Set(
			query.ACMEChallenge.CertificateId.Set(s.certificate.Id), query.ACMEChallenge.ClusterId.Set(s.certificate.ClusterId),
			query.ACMEChallenge.Type.Set(model.ACMEChallengeTypeDNS_01), query.ACMEChallenge.Status.Set(model.ACMEChallengeStatusPRESENTED),
			query.ACMEChallenge.Domain.Set(domain), query.ACMEChallenge.Token.Set(challenge.Token),
			query.ACMEChallenge.DnsName.Set(record.Hostname), query.ACMEChallenge.DnsValue.Set(record.Value),
			query.ACMEChallenge.ProviderRef.Set(id), query.ACMEChallenge.ExpiresAt.Set(expiresAt),
		).Do(ctx)
		if err != nil {
			_ = provider.Delete(ctx, record)
			return err
		}
	} else if challenge.Type == acme.ChallengeTypeHTTP01 {
		item, err := s.service.db.ACMEChallenge.Create().Set(
			query.ACMEChallenge.CertificateId.Set(s.certificate.Id), query.ACMEChallenge.ClusterId.Set(s.certificate.ClusterId),
			query.ACMEChallenge.Type.Set(model.ACMEChallengeTypeHTTP_01), query.ACMEChallenge.Status.Set(model.ACMEChallengeStatusPRESENTED),
			query.ACMEChallenge.Domain.Set(domain), query.ACMEChallenge.Token.Set(challenge.Token),
			query.ACMEChallenge.KeyAuth.Set(challenge.KeyAuthorization), query.ACMEChallenge.ExpiresAt.Set(expiresAt),
		).Do(ctx)
		if err != nil {
			return err
		}
		state.PublishJobs, err = s.publishHTTPChallenge(ctx, item)
		if err != nil {
			_, _ = s.service.db.ACMEChallenge.Delete().Where(query.ACMEChallenge.Id.Equals(item.Id)).DoMany(ctx)
			return err
		}
	} else {
		return fmt.Errorf("unsupported ACME challenge %q", challenge.Type)
	}
	s.service.httpState.Store(challenge.Token, state)
	return nil
}

func (s *challengeSolver) Wait(ctx context.Context, challenge acme.Challenge) error {
	value, ok := s.service.httpState.Load(challenge.Token)
	if !ok {
		return errors.New("ACME challenge state is unavailable")
	}
	state := value.(challengeState)
	if len(state.PublishJobs) > 0 {
		return s.service.waitPublishJobs(ctx, state.PublishJobs, 5*time.Minute)
	}
	if state.DNSRecord != nil {
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			values, err := net.DefaultResolver.LookupTXT(ctx, state.DNSRecord.Hostname)
			if err == nil {
				for _, value := range values {
					if value == state.DNSRecord.Value {
						return nil
					}
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}
	return nil
}

func (s *challengeSolver) CleanUp(ctx context.Context, challenge acme.Challenge) error {
	cleanupCtx := ctx
	if cleanupCtx.Err() != nil {
		var cancel context.CancelFunc
		cleanupCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
	}
	value, _ := s.service.httpState.LoadAndDelete(challenge.Token)
	if challenge.Type == acme.ChallengeTypeDNS01 && value != nil {
		state := value.(challengeState)
		if state.DNSRecord != nil && state.DNSProvider != nil {
			if err := state.DNSProvider.Delete(cleanupCtx, *state.DNSRecord); err != nil {
				return err
			}
		}
	}
	items, err := s.service.db.ACMEChallenge.Query().Where(
		query.ACMEChallenge.CertificateId.Equals(s.certificate.Id), query.ACMEChallenge.Token.Equals(challenge.Token),
	).Do(cleanupCtx)
	if err != nil {
		return err
	}
	var cleanupErrors []error
	for _, item := range items {
		if _, deleteErr := s.service.db.ACMEChallenge.Delete().Where(query.ACMEChallenge.Id.Equals(item.Id)).DoMany(cleanupCtx); deleteErr != nil {
			cleanupErrors = append(cleanupErrors, deleteErr)
			continue
		}
		if item.Type == model.ACMEChallengeTypeHTTP_01 {
			if _, publishErr := s.publishHTTPChallenge(cleanupCtx, &item); publishErr != nil {
				slog.Warn("cleanup ACME HTTP-01 challenge publish", "certificate_id", s.certificate.Id, "domain", item.Domain, "error", publishErr)
				cleanupErrors = append(cleanupErrors, publishErr)
			}
		}
	}
	return errors.Join(cleanupErrors...)
}

func (s *challengeSolver) publishHTTPChallenge(ctx context.Context, challenge *model.ACMEChallenge) ([]string, error) {
	domains, err := s.service.db.SiteDomain.Query().Where(query.SiteDomain.Hostname.Equals(challenge.Domain)).Do(ctx)
	if err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("HTTP-01 domain %q is not attached to a site", challenge.Domain)
	}
	return enqueueHTTPChallengeSites(ctx, s.service.publisher, domains)
}

func enqueueHTTPChallengeSites(ctx context.Context, publisher Publisher, domains []model.SiteDomain) ([]string, error) {
	jobs := make([]string, 0, len(domains))
	for _, domain := range domains {
		job, enqueueErr := publisher.EnqueueACMEChallenge(ctx, domain.SiteId)
		if enqueueErr != nil {
			return jobs, enqueueErr
		}
		jobs = append(jobs, job.Id)
	}
	return jobs, nil
}
