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
		// Persist the provider and exact TXT value before any remote side effect.
		item, err := s.service.db.ACMEChallenge.Create().Set(
			query.ACMEChallenge.CertificateId.Set(s.certificate.Id), query.ACMEChallenge.ClusterId.Set(s.certificate.ClusterId),
			query.ACMEChallenge.Type.Set(model.ACMEChallengeTypeDNS_01), query.ACMEChallenge.Status.Set(model.ACMEChallengeStatusPENDING),
			query.ACMEChallenge.Domain.Set(domain), query.ACMEChallenge.Token.Set(challenge.Token),
			query.ACMEChallenge.DnsName.Set(record.Hostname), query.ACMEChallenge.DnsValue.Set(record.Value),
			query.ACMEChallenge.ProviderRef.Set("config:"+config.Id), query.ACMEChallenge.ExpiresAt.Set(expiresAt),
		).Do(ctx)
		if err != nil {
			return err
		}
		id, err := provider.Upsert(ctx, record)
		if err != nil {
			return fmt.Errorf("present DNS-01 challenge for zone %s: %w", config.Zone, err)
		}
		record.ID = id
		state.DNSRecord = &record
		state.DNSProvider = provider
		_, err = s.service.db.ACMEChallenge.Update().Where(query.ACMEChallenge.Id.Equals(item.Id)).Set(query.ACMEChallenge.Status.Set(model.ACMEChallengeStatusPRESENTED)).Do(ctx)
		if err != nil {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return errors.Join(err, provider.Delete(cleanup, record))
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
			return errors.Join(err, s.CleanUp(ctx, challenge))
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
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	value, _ := s.service.httpState.LoadAndDelete(challenge.Token)
	state, _ := value.(challengeState)
	items, err := s.service.db.ACMEChallenge.Query().Where(
		query.ACMEChallenge.CertificateId.Equals(s.certificate.Id), query.ACMEChallenge.Token.Equals(challenge.Token),
	).Do(cleanupCtx)
	if err != nil {
		return err
	}
	var cleanupErrors []error
	for _, item := range items {
		if item.Type == model.ACMEChallengeTypeDNS_01 {
			if err := s.service.deleteChallengeTXT(cleanupCtx, &item, state); err != nil {
				cleanupErrors = append(cleanupErrors, err)
				continue
			}
		}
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

func (s *Service) deleteChallengeTXT(ctx context.Context, item *model.ACMEChallenge, state challengeState) error {
	if state.DNSProvider != nil && state.DNSRecord != nil {
		return state.DNSProvider.Delete(ctx, *state.DNSRecord)
	}
	if item.DnsName == nil || item.DnsValue == nil || *item.DnsValue == "" {
		return errors.New("incomplete persisted DNS challenge")
	}
	var provider dnsprovider.Provider
	var err error
	if item.ProviderRef != nil && strings.HasPrefix(*item.ProviderRef, "config:") {
		cfg, loadErr := s.db.DNSProviderConfig.FindFirst(ctx, query.DNSProviderConfig.Id.Equals(strings.TrimPrefix(*item.ProviderRef, "config:")), query.DNSProviderConfig.ClusterId.Equals(item.ClusterId))
		if loadErr != nil {
			return loadErr
		}
		provider, _, err = s.providerForConfig(cfg)
	} else {
		// Legacy rows stored a vendor record ID without the provider identity.
		provider, _, err = s.dnsProviderForDomain(ctx, item.ClusterId, item.Domain)
	}
	if err != nil {
		return err
	}
	// An empty ID makes both adapters look up the exact name, type and value.
	return provider.Delete(ctx, dnsprovider.Record{Hostname: *item.DnsName, Type: model.DNSRecordTypeTXT, Value: *item.DnsValue, Line: "default"})
}

// Slow provider calls must not block certificate job processing.
func (s *Service) runChallengeCleanup(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		s.cleanupExpiredChallenges(ctx, time.Now().UTC())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) cleanupExpiredChallenges(ctx context.Context, now time.Time) {
	items, err := s.db.ACMEChallenge.Query().Where(query.ACMEChallenge.ExpiresAt.Lt(now)).Do(ctx)
	if err != nil {
		slog.Warn("load expired ACME challenges", "error", err)
		return
	}
	for i := range items {
		if ctx.Err() != nil {
			return
		}
		item := &items[i]
		var cleanupErr error
		cleanup, cancel := context.WithTimeout(ctx, 30*time.Second)
		if item.Type == model.ACMEChallengeTypeDNS_01 {
			cleanupErr = s.deleteChallengeTXT(cleanup, item, challengeState{})
		}
		if cleanupErr == nil {
			_, cleanupErr = s.db.ACMEChallenge.Delete().Where(query.ACMEChallenge.Id.Equals(item.Id)).DoMany(cleanup)
		}
		cancel()
		if cleanupErr != nil {
			slog.Warn("retry expired ACME challenge cleanup", "challenge_id", item.Id, "error", cleanupErr)
		}
	}
}
