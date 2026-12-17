package edgeagent

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	_ "goveto-edge/caddy/compression"
	_ "goveto-edge/caddy/origingovernance"
	cachefs "goveto-edge/caddy/simplefs"
	_ "goveto-edge/caddy/splitmatch"
	"goveto-edge/internal/edgeprotocol"
	cachepolicy "goveto-edge/internal/policy"
)

type ConfigManager struct {
	mu            sync.Mutex
	sites         map[string]SiteConfig
	path          string
	defaultListen string
	nodeConfig    NodeConfig
	geoIPPath     string
	loadCaddy     func([]byte, bool) error
}

var ErrGeoIPUnavailable = errors.New("managed GeoIP database is not installed")

func NewConfigManager(path, defaultListen string) *ConfigManager {
	manager := &ConfigManager{
		sites:      map[string]SiteConfig{},
		nodeConfig: defaultNodeConfig(),
		loadCaddy:  caddy.Load,
	}
	manager.path = path
	manager.defaultListen = defaultListen
	if path != "" {
		manager.geoIPPath = filepath.Join(filepath.Dir(path), "geoip", "GeoLite2-City.mmdb")
	}
	return manager
}

func (m *ConfigManager) SetNodeConfig(config NodeConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateNodeConfig(config); err != nil {
		return err
	}

	encoded, err := renderManagedCaddyConfig(m.sites, m.defaultListen, m.geoIPPath, config)
	if err != nil {
		return err
	}
	if err = m.applyCaddyJSON(encoded, "node_config"); err != nil {
		return err
	}
	m.nodeConfig = config
	return nil
}

func (m *ConfigManager) Restore() error {
	if m.path == "" {
		return m.load(m.sites)
	}

	data, err := os.ReadFile(m.path)
	if os.IsNotExist(err) {
		return m.load(m.sites)
	}
	if err != nil {
		return err
	}

	var sites map[string]SiteConfig
	if err := json.Unmarshal(data, &sites); err != nil {
		return err
	}
	m.mu.Lock()
	m.sites = sites
	m.mu.Unlock()
	return m.load(sites)
}

func (m *ConfigManager) load(sites map[string]SiteConfig) error {
	encoded, err := renderManagedCaddyConfig(sites, m.defaultListen, m.geoIPPath, m.nodeConfig)
	if err != nil {
		return err
	}
	return m.applyCaddyJSON(encoded, "restore")
}

func (m *ConfigManager) applyCaddyJSON(encoded []byte, reason string) error {
	slog.Info("caddy lifecycle",
		"event", "caddy_load_begin",
		"reason", reason,
		"bytes", len(encoded),
		"force_reload", true,
		"idle_timeout", "30s",
		"h3_handshake_idle_timeout", "quic-go-default-5s",
		"h3_handshake_idle_configurable", false,
	)
	loader := m.loadCaddy
	if loader == nil {
		loader = caddy.Load
	}
	if err := loader(encoded, true); err != nil {
		slog.Error("caddy lifecycle", "event", "caddy_load_err", "reason", reason, "error", err)
		return err
	}
	slog.Info("caddy lifecycle", "event", "caddy_load_ok", "reason", reason, "bytes", len(encoded))
	return nil
}

func (m *ConfigManager) ApplySite(config SiteConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	previous, existed := m.sites[config.SiteID]
	if existed && config.Version == previous.Version {
		// Delivery is at least once. Compare the JSON representation so map
		// ordering and numeric types after a restart do not change identity.
		currentJSON, currentErr := json.Marshal(config)
		previousJSON, previousErr := json.Marshal(previous)
		if currentErr != nil || previousErr != nil {
			// The content cannot be compared; reject conservatively and keep
			// the underlying marshal error instead of blaming the content.
			return fmt.Errorf("compare site config version %d: marshal current: %v; marshal previous: %v", config.Version, currentErr, previousErr)
		}
		if bytes.Equal(currentJSON, previousJSON) {
			// Same version and content: accept the duplicate delivery without
			// re-applying the Caddy config. This intentionally does not
			// self-heal drift caused by an external Caddy reload.
			return nil
		}
		return errors.New("site config version already exists with different content")
	}
	if existed && config.Version < previous.Version {
		return errors.New("site config version is not newer")
	}

	candidate := cloneSites(m.sites)
	candidate[config.SiteID] = config

	encoded, err := renderManagedCaddyConfig(candidate, m.defaultListen, m.geoIPPath, m.nodeConfig)
	if err != nil {
		return fmt.Errorf("render site config: %w", err)
	}

	pending := m.path + ".pending"
	if err := persistSites(pending, candidate); err != nil {
		return fmt.Errorf("persist pending site config: %w", err)
	}

	if err := m.applyCaddyJSON(encoded, "apply_site"); err != nil {
		_ = os.Remove(pending)
		return fmt.Errorf("apply site config: %w", err)
	}

	if err := os.Rename(pending, m.path); err != nil {
		previousEncoded, renderErr := renderManagedCaddyConfig(m.sites, m.defaultListen, m.geoIPPath, m.nodeConfig)
		if renderErr != nil {
			_ = os.Remove(pending)
			return fmt.Errorf("promote site config: %w; render previous site config: %v", err, renderErr)
		}
		if rollbackErr := m.applyCaddyJSON(previousEncoded, "rollback"); rollbackErr != nil {
			return fmt.Errorf("promote site config: %w; restore caddy config: %v", err, rollbackErr)
		}
		_ = os.Remove(pending)
		return fmt.Errorf("promote site config: %w", err)
	}

	m.sites = candidate
	return nil
}

// ConfigVersion is the highest applied site config version on this node.
func (m *ConfigManager) ConfigVersion() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	var max uint64
	for _, site := range m.sites {
		if site.Version > max {
			max = site.Version
		}
	}
	return max
}

func (m *ConfigManager) SiteVersions() map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	versions := make(map[string]uint64, len(m.sites))
	for id, site := range m.sites {
		if site.Disabled {
			continue
		}
		versions[id] = site.Version
	}
	return versions
}

func (m *ConfigManager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	slog.Info("caddy lifecycle", "event", "caddy_stop_begin")
	if err := caddy.Stop(); err != nil {
		slog.Error("caddy lifecycle", "event", "caddy_stop_err", "error", err)
		return err
	}
	slog.Info("caddy lifecycle", "event", "caddy_stop_ok")
	return nil
}

// Reload reapplies all persisted sites after a managed node asset changes.
func (m *ConfigManager) Reload() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	encoded, err := renderManagedCaddyConfig(m.sites, m.defaultListen, m.geoIPPath, m.nodeConfig)
	if err != nil {
		return err
	}
	return m.applyCaddyJSON(encoded, "reload")
}

func (m *ConfigManager) Purge(_ context.Context, purge edgeprotocol.PurgeRequest) error {
	_, err := m.PurgeDetailed(purge)
	return err
}

func (m *ConfigManager) PurgeDetailed(purge edgeprotocol.PurgeRequest) (edgeprotocol.PurgeResult, error) {
	result := edgeprotocol.PurgeResult{Type: purge.Type}
	if err := purge.Validate(); err != nil {
		return result, fmt.Errorf("invalid purge request: %w", err)
	}
	m.mu.Lock()
	site, ok := m.sites[purge.SiteID]
	cacheDirectory := m.nodeConfig.CacheDirectory
	m.mu.Unlock()

	if !ok || site.Disabled {
		return result, errors.New("site config is not active")
	}
	_, configured, err := decodeCachePolicy(site.Cache)
	if err != nil {
		return result, fmt.Errorf("invalid site cache policy: %w", err)
	}
	if !configured {
		return result, errors.New("site cache is not configured")
	}
	if len(site.Domains) == 0 {
		return result, errors.New("site has no domain")
	}
	result.Objects, err = cachefs.Purge(
		filepath.Join(cacheDirectory, site.SiteID),
		purge.Type,
		site.Domains,
		purge.Values,
	)
	return result, err
}

func persistSites(path string, sites map[string]SiteConfig) error {
	if path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}

	data, err := json.Marshal(sites)
	if err != nil {
		return err
	}

	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, data, 0600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func cloneSites(source map[string]SiteConfig) map[string]SiteConfig {
	target := make(map[string]SiteConfig, len(source))
	for id, config := range source {
		target[id] = config
	}
	return target
}

func renderCaddyConfig(sites map[string]SiteConfig, defaultListen, _ string, nodeConfigs ...NodeConfig) ([]byte, error) {
	return renderManagedCaddyConfig(sites, defaultListen, "", nodeConfigs...)
}

type listenerServerKey struct {
	port int
	tls  bool
	h2   bool
	h3   bool
}

func (key listenerServerKey) name() string {
	mode := "http"
	if key.tls {
		mode = "https"
	}
	return "edge_" + mode + "_" + strconv.Itoa(key.port)
}

func listenerBindings(listener ListenerConfig) ([]listenerServerKey, error) {
	bindings := make([]listenerServerKey, 0, 2)
	if listener.HTTPEnabled {
		bindings = append(bindings, listenerServerKey{port: listener.HTTPPort})
	}
	if listener.HTTPSEnabled {
		bindings = append(bindings, listenerServerKey{
			port: listener.HTTPSPort,
			tls:  true,
			h2:   listener.HTTP2Enabled,
			h3:   listener.HTTP3Enabled,
		})
	}
	if len(bindings) == 2 && bindings[0].port == bindings[1].port {
		return nil, fmt.Errorf("HTTP and HTTPS cannot share port %d", bindings[0].port)
	}
	return bindings, nil
}

type managedServerBuilder struct {
	binding     listenerServerKey
	listen      string
	routes      []any
	errorRoutes []any
	policies    []any
	loggerNames map[string][]string
}

func newManagedServerBuilder(binding listenerServerKey, listen string) *managedServerBuilder {
	return &managedServerBuilder{binding: binding, listen: listen, loggerNames: make(map[string][]string)}
}

func (builder *managedServerBuilder) config() map[string]any {
	serverID := builder.binding.name()
	routes := make([]any, 0, len(builder.routes)+2)
	routes = append(routes, stripCaddyIdentityHeadersRoute("goveto_strip_identity_headers_"+serverID))
	routes = append(routes, cloneRoutesWithIDSuffix(builder.routes, "_"+serverID)...)
	routes = append(routes, map[string]any{
		"@id": "goveto_unmatched_host_" + serverID,
		"handle": []any{
			map[string]any{
				"handler":     "static_response",
				"status_code": http.StatusNotFound,
				"body":        "site host not configured\n",
			},
		},
		"terminal": true,
	})
	errorRoutes := make([]any, 0, len(builder.errorRoutes)+1)
	errorRoutes = append(errorRoutes, stripCaddyIdentityHeadersRoute("goveto_strip_identity_headers_errors_"+serverID))
	errorRoutes = append(errorRoutes, cloneRoutesWithIDSuffix(builder.errorRoutes, "_"+serverID)...)
	protocols := []string{"h1"}
	if builder.binding.h2 {
		protocols = append(protocols, "h2")
	}
	if builder.binding.h3 {
		protocols = append(protocols, "h3")
	}
	server := map[string]any{
		"listen":    []string{builder.listen},
		"protocols": protocols,
		// Shared HTTP-layer idle for H1/H2/H3. Caddy 2.11.4 has no separate
		// H3 handshake / QUIC MaxIdleTimeout field; quic-go keeps 5s / 30s.
		"idle_timeout":    durationMS(30_000),
		"routes":          routes,
		"automatic_https": map[string]any{"disable": true},
		"logs": map[string]any{
			"logger_names": builder.loggerNames, "skip_unmapped_hosts": true,
		},
		"errors": map[string]any{"routes": errorRoutes},
	}
	if builder.binding.tls {
		server["tls_connection_policies"] = builder.policies
	}
	return server
}

func cloneRoutesWithIDSuffix(routes []any, suffix string) []any {
	cloned := make([]any, len(routes))
	for index, route := range routes {
		cloned[index] = cloneRouteWithIDSuffix(route, suffix)
	}
	return cloned
}

// cloneRouteWithIDSuffix clones only route maps (and nested subroute handlers)
// where "@id" fields live, sharing immutable sub-maps (match, transport,
// headers, waf, etc.) across listeners instead of deep-cloning the entire tree.
func cloneRouteWithIDSuffix(value any, suffix string) any {
	route, ok := value.(map[string]any)
	if !ok {
		return value
	}
	cloned := make(map[string]any, len(route))
	for key, item := range route {
		switch key {
		case "@id":
			if id, ok := item.(string); ok {
				cloned[key] = id + suffix
				continue
			}
		case "handle":
			if handlers, ok := item.([]any); ok {
				hasSubroute := false
				for _, h := range handlers {
					if hm, ok := h.(map[string]any); ok {
						if _, hasRoutes := hm["routes"]; hasRoutes {
							hasSubroute = true
							break
						}
					}
				}
				if hasSubroute {
					clonedHandlers := make([]any, len(handlers))
					for i, h := range handlers {
						if hm, ok := h.(map[string]any); ok {
							if subRoutes, hasRoutes := hm["routes"].([]any); hasRoutes {
								clonedHM := make(map[string]any, len(hm))
								for hk, hv := range hm {
									if hk == "routes" {
										clonedHM[hk] = cloneRoutesWithIDSuffix(subRoutes, suffix)
									} else {
										clonedHM[hk] = hv
									}
								}
								clonedHandlers[i] = clonedHM
								continue
							}
						}
						clonedHandlers[i] = h
					}
					cloned[key] = clonedHandlers
					continue
				}
			}
		}
		cloned[key] = item
	}
	return cloned
}

func managedListenAddress(defaultListen string, port int) (string, error) {
	address := strings.TrimSpace(defaultListen)
	network := "tcp"
	if configuredNetwork, remainder, ok := strings.Cut(address, "/"); ok {
		if configuredNetwork != "tcp" && configuredNetwork != "tcp4" && configuredNetwork != "tcp6" {
			return "", fmt.Errorf("unsupported listener network %q", configuredNetwork)
		}
		network = configuredNetwork
		address = remainder
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return "", fmt.Errorf("parse EDGE_USER_LISTEN %q: %w", defaultListen, err)
	}
	return network + "/" + net.JoinHostPort(host, strconv.Itoa(port)), nil
}

func renderManagedCaddyConfig(sites map[string]SiteConfig, defaultListen, geoIPPath string, nodeConfigs ...NodeConfig) ([]byte, error) {
	nodeConfig := defaultNodeConfig()
	if len(nodeConfigs) > 0 {
		nodeConfig = nodeConfigs[0]
		if err := validateNodeConfig(nodeConfig); err != nil {
			return nil, err
		}
	}

	ids := make([]string, 0, len(sites))
	for id := range sites {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	customLogs := map[string]any{
		"default": map[string]any{
			"writer":  map[string]any{"output": "goveto_buffer"},
			"exclude": []string{"http.log.access"},
		},
	}

	serverBuilders := make(map[listenerServerKey]*managedServerBuilder)
	serverPorts := make(map[int]listenerServerKey)
	certificates := make([]any, 0)
	var geoIPValidationOnce sync.Once
	var geoIPValidationErr error
	validateGeoIP := func() error {
		geoIPValidationOnce.Do(func() {
			if geoIPPath == "" {
				geoIPValidationErr = ErrGeoIPUnavailable
				return
			}
			if _, err := validateCityDatabase(geoIPPath); err != nil {
				geoIPValidationErr = errors.Join(ErrGeoIPUnavailable, fmt.Errorf("validate managed GeoIP database: %w", err))
			}
		})
		return geoIPValidationErr
	}

	for _, id := range ids {
		site := sites[id]
		if site.Disabled {
			continue
		}
		bindings, err := listenerBindings(site.Listener)
		if err != nil {
			return nil, fmt.Errorf("site %s listener: %w", id, err)
		}
		if len(site.ACMEChallenges) > 0 {
			challengeBinding := listenerServerKey{port: 80}
			found := false
			for _, binding := range bindings {
				if binding == challengeBinding {
					found = true
					break
				}
			}
			if !found {
				bindings = append(bindings, challengeBinding)
			}
		}
		for _, binding := range bindings {
			if existing, ok := serverPorts[binding.port]; ok && existing != binding {
				if existing.tls != binding.tls {
					return nil, fmt.Errorf("site %s listener: port %d cannot mix HTTP and HTTPS", id, binding.port)
				}
				return nil, fmt.Errorf("site %s listener: port %d has incompatible HTTP/2 or HTTP/3 settings", id, binding.port)
			}
			serverPorts[binding.port] = binding
			if serverBuilders[binding] == nil {
				listen, listenErr := managedListenAddress(defaultListen, binding.port)
				if listenErr != nil {
					return nil, listenErr
				}
				serverBuilders[binding] = newManagedServerBuilder(binding, listen)
			}
		}
		acmeRoutes := make([]any, 0, len(site.ACMEChallenges))
		redirectRoutes := make([]any, 0, 1)
		routes := make([]any, 0, 16)
		errorRoutes := make([]any, 0, 4)
		policies := make([]any, 0, 1)
		loggerName := "site_" + id
		customLogs[loggerName] = map[string]any{
			"writer": map[string]any{
				"output": "goveto_buffer", "site_id": id, "config_version": site.Version,
			},
			"encoder": accessLogEncoder(),
			"include": []string{"http.log.access." + loggerName},
		}

		listener := site.Listener
		for _, challenge := range site.ACMEChallenges {
			if challenge.Domain == "" || challenge.Token == "" || challenge.KeyAuth == "" {
				return nil, fmt.Errorf("site %s has invalid ACME HTTP-01 challenge", id)
			}
			acmeRoutes = append(acmeRoutes, map[string]any{
				"@id": "site_" + id + "_acme_" + challenge.Token,
				"match": []any{map[string]any{
					"host": []string{challenge.Domain},
					"path": []string{"/.well-known/acme-challenge/" + challenge.Token},
				}},
				"handle": []any{map[string]any{
					"handler": "static_response", "status_code": 200, "body": challenge.KeyAuth,
					"headers": map[string][]string{"Content-Type": {"text/plain"}},
				}},
				"terminal": true,
			})
		}
		// Cache invalidation is available only through authenticated management
		// tasks. Never forward a data-plane PURGE request to an origin.
		rejectPurgeRoute := map[string]any{
			"@id": "site_" + id + "_reject_purge",
			"match": []any{
				map[string]any{
					"host":   site.Domains,
					"method": []string{"PURGE"},
				},
			},
			"handle": []any{
				map[string]any{
					"handler":     "static_response",
					"status_code": http.StatusMethodNotAllowed,
				},
			},
			"terminal": true,
		}
		routes = append(routes, rejectPurgeRoute)
		deliveryPolicy, deliveryConfigured, err := decodeDeliveryPolicy(site.Delivery)
		if err != nil {
			return nil, fmt.Errorf("site %s delivery policy: %w", id, err)
		}
		if deliveryConfigured {
			if err = validateDeliveryPoolProtocols(deliveryPolicy); err != nil {
				return nil, fmt.Errorf("site %s delivery policy: %w", id, err)
			}
			routes = append(routes, deliveryPreludeRoutes(site, deliveryPolicy)...)
			errorRoutes = append(errorRoutes, deliveryErrorRoutes(site, deliveryPolicy)...)
		}
		errorRoutes = append(errorRoutes, map[string]any{
			"@id":   "site_" + id + "_error_fallback",
			"match": []any{map[string]any{"host": site.Domains}},
			"handle": []any{
				handlerErrorLogAppender(),
				map[string]any{"handler": "static_response", "status_code": "{http.error.status_code}"},
			},
			"terminal": true,
		})

		if listener.RedirectHTTPToHTTPS {
			redirectRoutes = append(redirectRoutes, rejectPurgeRoute)
			redirectPort := ""
			if listener.HTTPSPort != 443 {
				redirectPort = ":" + strconv.Itoa(listener.HTTPSPort)
			}
			redirectRoutes = append(redirectRoutes, map[string]any{
				"@id": "site_" + id + "_redirect",
				"match": []any{
					map[string]any{
						"host":     site.Domains,
						"protocol": "http",
					},
				},
				"handle": []any{
					map[string]any{
						"handler":     "static_response",
						"status_code": 301,
						"headers": map[string]any{
							"Location": []string{"https://{http.request.host}" + redirectPort + "{http.request.uri}"},
						},
					},
				},
				"terminal": true,
			})
		}

		handlers := []any{
			logAppender("upstream_address", "{goveto.origin.address}"),
			logAppender("upstream_status", "{http.reverse_proxy.status_code}"),
		}
		wafPolicy, wafConfigured, err := decodeWAFPolicy(site.WAF, geoIPPath, validateGeoIP)
		if err != nil {
			return nil, fmt.Errorf("site %s WAF policy: %w", id, err)
		}
		if wafConfigured && wafPolicy.Enabled {
			securityHandler := map[string]any{
				"handler": "goveto_waf",
				"site_id": id,
				"waf":     wafPolicy,
			}
			if secret := stringMapValue(site.WAF, "challenge_secret"); secret != "" {
				securityHandler["challenge_secret"] = secret
			}
			handlers = append(handlers, securityHandler)
		}
		if listener.HSTSEnabled {
			value := "max-age=" + strconv.Itoa(listener.HSTSMaxAge)
			if listener.HSTSIncludeSubdomains {
				value += "; includeSubDomains"
			}
			if listener.HSTSPreload {
				value += "; preload"
			}
			handlers = append(handlers, map[string]any{
				"handler": "headers",
				"response": map[string]any{
					"set": map[string][]string{
						"Strict-Transport-Security": {value},
					},
				},
			})
		}
		compressionPolicy, compressionConfigured, err := decodeCompressionPolicy(site.Compression)
		if err != nil {
			return nil, fmt.Errorf("site %s compression policy: %w", id, err)
		}
		if compressionConfigured && compressionPolicy.Enabled {
			handlers = append(handlers, map[string]any{
				"handler":             "goveto_compression",
				"extensions":          compressionPolicy.Extensions,
				"excluded_extensions": compressionPolicy.ExcludedExtensions,
				"mime_types":          compressionPolicy.MIMETypes,
				"recompress":          compressionPolicy.Recompress,
				"minimum_length":      compressionPolicy.MinimumLength,
				"maximum_length":      compressionPolicy.MaximumLength,
				"excluded_paths":      compressionPolicy.ExcludedPaths,
			})
		}
		if deliveryConfigured && len(deliveryPolicy.ResponseHeaders) > 0 {
			handlers = append(handlers, deliveryResponseHandler(deliveryPolicy))
		}

		originPolicy := edgeprotocol.NormalizeOriginPolicy(site.OriginPolicy)
		// Ejection only helps when another origin can receive the request. A
		// single-origin site must keep routing to its sole origin even after errors.
		passiveHealthEnabled := originPolicy.PassiveHealth.Enabled && len(site.Origins) > 1
		upstreams := make([]any, 0, len(site.Origins))
		originBackends := make([]any, 0, len(site.Origins))
		for _, origin := range site.Origins {
			dial := originDialAddress(origin.Address, originPolicy.Transport.IPVersion)
			upstream := map[string]any{"dial": dial}
			if passiveHealthEnabled && originPolicy.PassiveHealth.UnhealthyRequestCount > 0 {
				upstream["max_requests"] = originPolicy.PassiveHealth.UnhealthyRequestCount
			}
			upstreams = append(upstreams, upstream)
			weight := origin.Weight
			if weight < 1 {
				weight = 1
			}
			originBackends = append(originBackends, map[string]any{
				"dial": dial, "host_header": origin.HostHeader, "weight": weight, "priority": origin.Priority,
			})
		}

		policy := site.Scheduler
		if policy == "" {
			policy = "round_robin"
		}
		if !supportedOriginScheduler(policy) {
			return nil, fmt.Errorf("unsupported Caddy scheduler %q", policy)
		}
		retryExpression := "{http.reverse_proxy.is_transport_error} == true"
		if passiveHealthEnabled && len(originPolicy.PassiveHealth.UnhealthyStatus) > 0 {
			retryExpression += " || {http.reverse_proxy.status_code} in " + formatStatusList(originPolicy.PassiveHealth.UnhealthyStatus)
		}
		reverseProxy := map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": upstreams,
			"load_balancing": map[string]any{
				"selection_policy": map[string]any{
					"policy": "goveto_origin", "site_id": id, "scheduler": policy, "backends": originBackends,
				},
				"retries":      originPolicy.Retry.Retries,
				"try_duration": durationMS(originPolicy.Retry.TryDurationMS),
				"try_interval": durationMS(originPolicy.Retry.TryIntervalMS),
				"retry_match": []any{map[string]any{
					"method":     []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions, http.MethodTrace},
					"expression": retryExpression,
				}},
			},
		}
		healthChecks := map[string]any{}
		if passiveHealthEnabled {
			passive := map[string]any{
				"fail_duration": durationMS(originPolicy.PassiveHealth.FailDurationMS),
				"max_fails":     originPolicy.PassiveHealth.MaxFails,
			}
			if len(originPolicy.PassiveHealth.UnhealthyStatus) > 0 {
				passive["unhealthy_status"] = originPolicy.PassiveHealth.UnhealthyStatus
			}
			if originPolicy.PassiveHealth.UnhealthyLatencyMS > 0 {
				passive["unhealthy_latency"] = durationMS(originPolicy.PassiveHealth.UnhealthyLatencyMS)
			}
			healthChecks["passive"] = passive
		}
		if len(healthChecks) > 0 {
			reverseProxy["health_checks"] = healthChecks
		}

		transport := map[string]any{
			"protocol":                "goveto_http",
			"site_id":                 id,
			"dial_timeout":            durationMS(originPolicy.Transport.DialTimeoutMS),
			"response_header_timeout": durationMS(originPolicy.Transport.ResponseHeaderTimeoutMS),
			"read_timeout":            durationMS(originPolicy.Transport.ReadTimeoutMS),
			"write_timeout":           durationMS(originPolicy.Transport.WriteTimeoutMS),
			"keep_alive": map[string]any{
				"max_idle_conns_per_host": originPolicy.Transport.KeepAliveMaxIdleConnsPerHost,
				"idle_timeout":            durationMS(originPolicy.Transport.KeepAliveIdleTimeoutMS),
			},
		}
		if passiveHealthEnabled && len(originPolicy.PassiveHealth.UnhealthyStatus) > 0 {
			transport["unhealthy_status"] = originPolicy.PassiveHealth.UnhealthyStatus
		}
		if originPolicy.Transport.MaxConnsPerHost > 0 {
			transport["max_conns_per_host"] = originPolicy.Transport.MaxConnsPerHost
		}
		if strings.EqualFold(site.Origins[0].Protocol, "https") {
			tlsConfig := map[string]any{
				"handshake_timeout":    durationMS(originPolicy.Transport.TLSHandshakeTimeoutMS),
				"server_name":          originPolicy.Transport.TLSServerName,
				"insecure_skip_verify": originPolicy.Transport.TLSInsecureSkipVerify,
			}
			trustedCertificates, err := inlineCACertificates(originPolicy.Transport.TLSRootCAPEM)
			if err != nil {
				return nil, fmt.Errorf("site %s origin private CA: %w", id, err)
			}
			if len(trustedCertificates) > 0 {
				tlsConfig["ca"] = map[string]any{"provider": "inline", "trusted_ca_certs": trustedCertificates}
			}
			transport["tls"] = tlsConfig
			transport["client_certificate_pem"] = originPolicy.Transport.TLSClientCertificatePEM
			transport["client_private_key_pem"] = originPolicy.Transport.TLSClientPrivateKeyPEM
		}
		if deliveryConfigured && deliveryPolicy.Protocols.GRPC {
			transport["versions"] = []string{"1.1", "2", "h2c"}
		}
		reverseProxy["transport"] = transport

		requestHeaders := cloneHeaders(originPolicy.Headers)
		requestHeaders["Host"] = []string{"{goveto.origin.host}"}
		reverseProxy["headers"] = map[string]any{
			"request": map[string]any{
				"set":    requestHeaders,
				"delete": []string{"Via"},
			},
		}
		if deliveryConfigured {
			applyDeliveryProxy(reverseProxy, deliveryPolicy)
		}

		originMetrics := map[string]any{
			"handler": "goveto_origin_metrics", "site_id": id, "timeout": durationMS(originPolicy.TimeoutMS),
		}
		if wafPolicy.TrustedProxyChain {
			originMetrics["trusted_proxies"] = wafPolicy.TrustedProxies
		}
		if deliveryConfigured && deliveryPolicy.CORS.Enabled {
			routes = append(routes, deliveryCORSRoute(site, deliveryPolicy))
		}
		if deliveryConfigured && (len(deliveryPolicy.Splits) > 0 || len(deliveryPolicy.OriginPools) > 0) {
			poolRoutes, routeErr := deliveryPoolRoutes(site, deliveryPolicy, handlers, reverseProxy, originPolicy, originMetrics, nodeConfig)
			if routeErr != nil {
				return nil, fmt.Errorf("site %s delivery pools: %w", id, routeErr)
			}
			routes = append(routes, poolRoutes...)
		}

		if cachePolicy, ok, err := decodeCachePolicy(site.Cache); err != nil {
			return nil, fmt.Errorf("site %s cache policy: %w", id, err)
		} else if ok && len(cachePolicy.Rules) > 0 && !cachePolicy.DevMode {
			for ruleIndex, rule := range cachePolicy.Rules {
				cachedHandlers := append([]any(nil), handlers...)
				cachedHandlers = append(cachedHandlers,
					govetoCacheHandler(id, cachePolicy, rule, nodeConfig),
					originMetrics, reverseProxy,
				)
				routes = append(routes, map[string]any{
					"@id":      "site_" + id + "_cache_" + strconv.Itoa(ruleIndex),
					"match":    []any{govetoCacheMatcher(site.Domains, cachePolicy, rule)},
					"handle":   cachedHandlers,
					"terminal": true,
				})
			}
		}

		handlers = append(handlers, originMetrics, reverseProxy)
		routes = append(routes, map[string]any{
			"@id": "site_" + id,
			"match": []any{
				map[string]any{"host": site.Domains},
			},
			"handle":   handlers,
			"terminal": true,
		})

		if listener.HTTPSEnabled {
			minimum := "tls1.2"
			if listener.TLSMinVersion == "TLS1_3" {
				minimum = "tls1.3"
			}
			policies = append(policies, map[string]any{
				"match": map[string]any{
					"sni": site.Domains,
				},
				"protocol_min": minimum,
			})
			for _, certificate := range site.Certificates {
				certificates = append(certificates, map[string]any{
					"certificate": certificate.CertificatePEM,
					"key":         certificate.PrivateKeyPEM,
				})
			}
		}
		for _, binding := range bindings {
			builder := serverBuilders[binding]
			if binding.tls {
				builder.routes = append(builder.routes, routes...)
				builder.errorRoutes = append(builder.errorRoutes, errorRoutes...)
			} else {
				builder.routes = append(builder.routes, acmeRoutes...)
				isConfiguredHTTP := listener.HTTPEnabled && binding.port == listener.HTTPPort
				if !isConfiguredHTTP {
					// Temporary HTTP-01 listener serves only challenge routes.
				} else if listener.RedirectHTTPToHTTPS {
					builder.routes = append(builder.routes, redirectRoutes...)
				} else {
					builder.routes = append(builder.routes, routes...)
					builder.errorRoutes = append(builder.errorRoutes, errorRoutes...)
				}
			}
			for _, domain := range site.Domains {
				builder.loggerNames[strings.ToLower(domain)] = []string{loggerName}
			}
			if binding.tls {
				builder.policies = append(builder.policies, policies...)
			}
		}
	}
	servers := make(map[string]any, len(serverBuilders))
	for binding, builder := range serverBuilders {
		servers[binding.name()] = builder.config()
	}
	config := map[string]any{
		"admin":   map[string]any{"disabled": true},
		"logging": map[string]any{"logs": customLogs},
		"apps": map[string]any{
			"http": map[string]any{
				"servers": servers,
			},
			"tls": map[string]any{
				"certificates": map[string]any{
					"load_pem": certificates,
				},
			},
		},
	}
	return json.Marshal(config)
}

func accessLogEncoder() map[string]any {
	headers := map[string]struct{}{
		"authorization": {}, "cf-connecting-ip": {}, "cookie": {}, "forwarded": {},
		"proxy-authorization": {}, "set-cookie": {}, "true-client-ip": {}, "x-api-key": {},
		"x-forwarded-for": {}, "x-real-ip": {},
	}
	for header := range logPolicyFromEnv().RedactedHeaders {
		headers[header] = struct{}{}
	}
	redacted := make([]string, 0, len(headers))
	for header := range headers {
		redacted = append(redacted, header)
	}
	sort.Strings(redacted)
	return map[string]any{"format": "goveto_access", "redacted_headers": redacted}
}

func decodeCachePolicy(raw map[string]any) (cachepolicy.CachePolicy, bool, error) {
	if raw == nil {
		return cachepolicy.CachePolicy{}, false, nil
	}

	data, err := json.Marshal(raw)
	if err != nil {
		return cachepolicy.CachePolicy{}, false, err
	}

	var policy cachepolicy.CachePolicy
	if err = json.Unmarshal(data, &policy); err != nil {
		return policy, false, err
	}
	if err = policy.NormalizeAndValidate(); err != nil {
		return policy, false, err
	}
	return policy, true, nil
}

func decodeCompressionPolicy(raw map[string]any) (cachepolicy.CompressionPolicy, bool, error) {
	if raw == nil {
		return cachepolicy.CompressionPolicy{}, false, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return cachepolicy.CompressionPolicy{}, false, err
	}
	policy := cachepolicy.DefaultCompressionPolicy()
	if err = json.Unmarshal(data, &policy); err != nil {
		return policy, false, err
	}
	if err = policy.NormalizeAndValidate(); err != nil {
		return policy, false, err
	}
	return policy, true, nil
}

func decodeWAFPolicy(raw map[string]any, geoIPPath string, validateGeoIP func() error) (cachepolicy.WAFPolicy, bool, error) {
	if raw == nil {
		return cachepolicy.WAFPolicy{}, false, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return cachepolicy.WAFPolicy{}, false, err
	}
	policy := cachepolicy.WAFPolicy{}
	if err = json.Unmarshal(data, &policy); err != nil {
		return policy, false, err
	}
	if err = policy.NormalizeAndValidate(); err != nil {
		return policy, false, err
	}
	if policy.NeedsGeoIP() {
		if err = validateGeoIP(); err != nil {
			return policy, false, err
		}
		policy.GeoIPDatabase = geoIPPath
	}
	return policy, true, nil
}

func govetoCacheMatcher(hosts []string, cachePolicy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) map[string]any {
	matcher := map[string]any{
		"method": effectiveRuleMethods(cachePolicy, rule),
		"goveto_cache": map[string]any{
			"conditions":           rule.Conditions,
			"cache_range_requests": effectiveRuleCacheRange(cachePolicy, rule),
			"bypass_cache_control": effectiveRuleBypass(cachePolicy, rule),
		},
	}
	if len(hosts) > 0 {
		matcher["host"] = hosts
	}
	return matcher
}

func govetoCacheHandler(siteID string, cachePolicy cachepolicy.CachePolicy, rule cachepolicy.CacheRule, nodeConfig NodeConfig) map[string]any {
	key := effectiveRuleKey(cachePolicy, rule)
	stale := effectiveRuleStale(cachePolicy, rule)
	methods := effectiveRuleMethods(cachePolicy, rule)
	return map[string]any{
		"handler":                    "goveto_cache",
		"site_id":                    siteID,
		"path":                       filepath.Join(nodeConfig.CacheDirectory, siteID),
		"auto_max_size":              nodeConfig.AutoMaxSize,
		"max_size_bytes":             nodeConfig.MaxSizeBytes,
		"max_disk_usage_percent":     nodeConfig.MaxDiskUsagePercent,
		"key_parts":                  key.Parts,
		"key_headers":                append([]string(nil), key.Headers...),
		"key_query_normalize":        key.Query.NormalizeEnabled(),
		"key_query_include":          key.Query.Include,
		"key_query_exclude":          key.Query.Exclude,
		"key_cookies":                append([]string(nil), key.Cookies...),
		"hash_key":                   false,
		"hide_key":                   false,
		"default_ttl":                rule.TTL.DefaultSeconds,
		"status_ttl":                 rule.TTL.Status,
		"stale_if_error_ttl":         staleIfErrorTTL(stale),
		"stale_while_revalidate_ttl": staleWhileRevalidateTTL(stale),
		"max_body_bytes":             cachePolicy.MaxBodyBytes,
		"coalesce":                   effectiveRuleCoalescing(cachePolicy, rule, methods),
		"x_cache":                    cachePolicy.ResponseHeaders.XCache,
		"age":                        cachePolicy.ResponseHeaders.Age,
		"debug":                      nodeConfig.DebugMode,
		"override_client_ttl":        rule.TTL.OverrideClientTTL,
		"client_ttl":                 rule.TTL.ClientSeconds,
		"bypass_cache_control":       effectiveRuleBypass(cachePolicy, rule),
		"surrogate_key_header":       cachePolicy.SurrogateKeyHeader,
	}
}

func effectiveRuleMethods(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) []string {
	if len(rule.Methods) > 0 {
		return rule.Methods
	}
	return policy.Methods
}

func effectiveRuleBypass(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) []string {
	if rule.BypassCacheControl != nil {
		return *rule.BypassCacheControl
	}
	return policy.BypassCacheControl
}

func effectiveRuleCacheRange(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) bool {
	if rule.CacheRangeRequests != nil {
		return *rule.CacheRangeRequests
	}
	return policy.CacheRangeRequests
}

func effectiveRuleKey(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) cachepolicy.CacheKey {
	if rule.CacheKey != nil {
		return *rule.CacheKey
	}
	return policy.CacheKey
}

func effectiveRuleStale(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule) cachepolicy.CacheStale {
	if rule.Stale != nil {
		return *rule.Stale
	}
	return policy.Stale
}

func effectiveRuleCoalescing(policy cachepolicy.CachePolicy, rule cachepolicy.CacheRule, methods []string) bool {
	enabled := policy.RequestCoalescing
	if rule.RequestCoalescing != nil {
		enabled = *rule.RequestCoalescing
	}
	if !enabled {
		return false
	}
	for _, method := range methods {
		if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
			return false
		}
	}
	return true
}

func staleIfErrorTTL(stale cachepolicy.CacheStale) int {
	if !stale.Enabled {
		return 0
	}
	return stale.IfErrorSeconds
}

func staleWhileRevalidateTTL(stale cachepolicy.CacheStale) int {
	if !stale.Enabled {
		return 0
	}
	return stale.WhileRevalidateSeconds
}

func containsFold(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}

func cacheKeyHasPart(key cachepolicy.CacheKey, target string) bool {
	for _, part := range key.Parts {
		if part == target {
			return true
		}
	}
	return false
}

func durationMS(value int) time.Duration {
	return time.Duration(value) * time.Millisecond
}

func formatStatusList(statuses []int) string {
	encoded, _ := json.Marshal(statuses)
	return string(encoded)
}

func originDialAddress(address, policy string) string {
	switch policy {
	case "ipv4":
		return "tcp4/" + address
	case "ipv6":
		return "tcp6/" + address
	default:
		return address
	}
}

func supportedOriginScheduler(policy string) bool {
	switch policy {
	case "round_robin", "weighted_round_robin", "least_conn", "random", "first", "ip_hash":
		return true
	default:
		return false
	}
}

func cloneHeaders(source map[string][]string) map[string][]string {
	target := make(map[string][]string, len(source)+1)
	for name, values := range source {
		target[name] = append([]string(nil), values...)
	}
	return target
}

// stripCaddyIdentityHeadersRoute removes response headers that advertise Caddy
// (Server: Caddy, Via: ... Caddy) from every response, including error pages.
func stripCaddyIdentityHeadersRoute(id string) map[string]any {
	return map[string]any{
		"@id": id,
		"handle": []any{
			map[string]any{
				"handler": "headers",
				"response": map[string]any{
					"deferred": true,
					"delete":   []string{"Server", "Via"},
				},
			},
		},
	}
}

func inlineCACertificates(pemValues []string) ([]string, error) {
	var certificates []string
	for index, value := range pemValues {
		remaining := []byte(value)
		found := false
		for len(strings.TrimSpace(string(remaining))) > 0 {
			block, rest := pem.Decode(remaining)
			if block == nil {
				return nil, fmt.Errorf("entry %d contains invalid PEM", index)
			}
			remaining = rest
			if block.Type != "CERTIFICATE" {
				continue
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil, fmt.Errorf("entry %d: %w", index, err)
			}
			certificates = append(certificates, base64.StdEncoding.EncodeToString(block.Bytes))
			found = true
		}
		if !found {
			return nil, fmt.Errorf("entry %d contains no certificate", index)
		}
	}
	return certificates, nil
}

func stringMapValue(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func cloneMap(source map[string]any) map[string]any {
	target := make(map[string]any, len(source)+1)
	for key, value := range source {
		target[key] = value
	}
	return target
}
