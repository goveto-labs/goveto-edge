// Package adminsettings exposes instance-level settings to platform administrators.
package adminsettings

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/labstack/echo/v5"

	"goveto-edge/internal/analytics"
	authn "goveto-edge/internal/auth"
	"goveto-edge/internal/clusteraccess"
	"goveto-edge/internal/edgecontrol"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/rbac"
	"goveto-edge/internal/releasecheck"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage/gen/client"
)

type response struct {
	MetricsEnabled            bool                        `json:"metrics_enabled"`
	MetricsTokenConfigured    bool                        `json:"metrics_token_configured"`
	AgentGatewayPublicAddress string                      `json:"agent_gateway_public_address"`
	HTTPProxy                 settings.HTTPProxyConfig    `json:"http_proxy"`
	Authentication            authenticationResponse      `json:"authentication"`
	JobRetention              settings.JobRetentionConfig `json:"job_retention"`
	AgentAutoUpgradeEnabled   bool                        `json:"agent_auto_upgrade_enabled"`
	RestartRequired           bool                        `json:"restart_required"`
	Restarting                bool                        `json:"restarting"`
}

type authenticationResponse struct {
	LocalLoginEnabled bool                             `json:"local_login_enabled"`
	RequireTOTP       bool                             `json:"require_totp"`
	Registration      registrationResponse             `json:"registration"`
	Providers         []authenticationProviderResponse `json:"providers"`
}

type registrationResponse struct {
	Enabled          bool   `json:"enabled"`
	CaptchaProvider  string `json:"captcha_provider"`
	CaptchaSiteKey   string `json:"captcha_site_key"`
	SecretConfigured bool   `json:"captcha_secret_configured"`
}

type authenticationProviderResponse struct {
	ID                     string                    `json:"id"`
	Type                   settings.AuthProviderType `json:"type"`
	Preset                 string                    `json:"preset"`
	Enabled                bool                      `json:"enabled"`
	ProviderName           string                    `json:"provider_name"`
	IssuerURL              string                    `json:"issuer_url"`
	AuthorizationURL       string                    `json:"authorization_url"`
	TokenURL               string                    `json:"token_url"`
	UserInfoURL            string                    `json:"user_info_url"`
	EmailURL               string                    `json:"email_url"`
	ClientID               string                    `json:"client_id"`
	ClientSecretConfigured bool                      `json:"client_secret_configured"`
	RedirectURL            string                    `json:"redirect_url"`
	Scopes                 []string                  `json:"scopes"`
	AutoCreateUsers        bool                      `json:"auto_create_users"`
}

type updateRequest struct {
	MetricsEnabled            *bool                       `json:"metrics_enabled"`
	MetricsToken              string                      `json:"metrics_token"`
	AgentGatewayPublicAddress string                      `json:"agent_gateway_public_address"`
	HTTPProxy                 settings.HTTPProxyConfig    `json:"http_proxy"`
	Authentication            authenticationRequest       `json:"authentication"`
	JobRetention              settings.JobRetentionConfig `json:"job_retention"`
	AgentAutoUpgradeEnabled   *bool                       `json:"agent_auto_upgrade_enabled"`
	Restart                   bool                        `json:"restart"`
}

type authenticationRequest struct {
	LocalLoginEnabled bool                            `json:"local_login_enabled"`
	RequireTOTP       bool                            `json:"require_totp"`
	Registration      registrationRequest             `json:"registration"`
	Providers         []authenticationProviderRequest `json:"providers"`
}

type registrationRequest struct {
	Enabled         bool   `json:"enabled"`
	CaptchaProvider string `json:"captcha_provider"`
	CaptchaSiteKey  string `json:"captcha_site_key"`
	CaptchaSecret   string `json:"captcha_secret"`
}

type gatewayAddressAuthority interface {
	PrepareGatewayAddressUpdate(string) (func(), error)
}

type gatewayAddressNotifier interface {
	NotifyAuthorityUpdateTx(context.Context, *client.Client, string) error
}

type applyPreparedAdminSettings func(
	context.Context,
	*settings.PreparedAdminSettingsUpdate,
	func(*client.Client) error,
) error

func persistAdminSettingsUpdate(
	ctx context.Context,
	prepared *settings.PreparedAdminSettingsUpdate,
	addressChanged bool,
	address string,
	authority gatewayAddressAuthority,
	gateway gatewayAddressNotifier,
	apply applyPreparedAdminSettings,
) error {
	applyGatewayAddress := func() {}
	if addressChanged && authority != nil {
		var err error
		applyGatewayAddress, err = authority.PrepareGatewayAddressUpdate(address)
		if err != nil {
			return err
		}
	}
	var notifyGatewayAddress func(*client.Client) error
	if addressChanged && gateway != nil {
		notifyGatewayAddress = func(tx *client.Client) error {
			return gateway.NotifyAuthorityUpdateTx(ctx, tx, address)
		}
	}
	if err := apply(ctx, prepared, notifyGatewayAddress); err != nil {
		return err
	}
	applyGatewayAddress()
	return nil
}

func buildCaptchaConfig(input registrationRequest, current settings.CaptchaConfig) (settings.CaptchaConfig, error) {
	config := settings.CaptchaConfig{
		Provider: input.CaptchaProvider, SiteKey: input.CaptchaSiteKey, SecretKey: input.CaptchaSecret,
	}
	if err := config.NormalizeAndValidate(false); err != nil {
		return settings.CaptchaConfig{}, err
	}
	if config.Provider == current.Provider && current.SecretConfigured {
		config.SecretConfigured = true
	}
	if err := config.NormalizeAndValidate(input.Enabled); err != nil {
		return settings.CaptchaConfig{}, err
	}
	return config, nil
}

type authenticationProviderRequest struct {
	ID               string                    `json:"id"`
	Type             settings.AuthProviderType `json:"type"`
	Preset           string                    `json:"preset"`
	Enabled          bool                      `json:"enabled"`
	ProviderName     string                    `json:"provider_name"`
	IssuerURL        string                    `json:"issuer_url"`
	AuthorizationURL string                    `json:"authorization_url"`
	TokenURL         string                    `json:"token_url"`
	UserInfoURL      string                    `json:"user_info_url"`
	EmailURL         string                    `json:"email_url"`
	ClientID         string                    `json:"client_id"`
	ClientSecret     string                    `json:"client_secret"`
	RedirectURL      string                    `json:"redirect_url"`
	Scopes           []string                  `json:"scopes"`
	AutoCreateUsers  bool                      `json:"auto_create_users"`
}

func Register(
	e *echo.Echo,
	db *client.Client,
	settingStore *settings.Store,
	cipher settings.SecretCipher,
	authority *edgecontrol.Authority,
	gateway *edgecontrol.Gateway,
	restartControlPlane func(),
	logs *analytics.Store,
) {
	adminGroup := e.Group(
		"/api/v1/admin",
		authn.RequireAuth,
		clusteraccess.RequirePlatform(db, rbac.PermissionPlatformSettingsManage),
	)
	adminGroup.GET("/update-check", checkUpdate(releasecheck.NewChecker()))

	group := adminGroup.Group("/settings")
	group.GET("/log-server", func(c *echo.Context) error {
		if logs == nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "analytics unavailable")
		}
		return types.JSON(c, http.StatusOK, logs.LogServerStatus())
	})
	group.PUT("/log-server", updateLogServer(settingStore, cipher, logs))
	group.POST("/log-server/test", testLogServer(cipher, logs))
	group.GET("", get(settingStore, cipher))
	group.PUT("", update(settingStore, cipher, authority, gateway, restartControlPlane))
}

// @summary Check for control-plane updates
// @description Query GitHub Releases for a newer control-plane container image release.
// @Tags admin settings
func checkUpdate(checker *releasecheck.Checker) echo.HandlerFunc {
	return func(c *echo.Context) error {
		refresh := strings.EqualFold(c.QueryParam("refresh"), "1") ||
			strings.EqualFold(c.QueryParam("refresh"), "true")
		return types.JSON(c, http.StatusOK, checker.Check(c.Request().Context(), refresh))
	}
}

// @summary Get instance settings
// @description Return system-level settings visible to platform administrators.
// @Tags admin settings
func get(settingStore *settings.Store, cipher settings.SecretCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		result, err := readResponse(c, settingStore, cipher, false, false)
		if err != nil {
			return err
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

// @summary Update instance settings
// @description Update system-level settings as a platform administrator.
// @Tags admin settings
func update(
	settingStore *settings.Store,
	cipher settings.SecretCipher,
	authority *edgecontrol.Authority,
	gateway *edgecontrol.Gateway,
	restartControlPlane func(),
) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input updateRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		address, err := settings.ValidateAgentGatewayPublicAddress(input.AgentGatewayPublicAddress)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if err = input.HTTPProxy.NormalizeAndValidate(); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if err = input.JobRetention.Validate(); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}

		currentAddress, _, err := settingStore.AgentGatewayPublicAddress(c.Request().Context())
		if err != nil {
			return err
		}
		currentProxy, _, err := settingStore.HTTPProxy(c.Request().Context())
		if err != nil {
			return err
		}
		currentProviders, _, err := settingStore.AuthProviders(c.Request().Context(), cipher)
		if err != nil {
			return err
		}
		currentLocalLogin, err := settingStore.LocalLoginEnabled(c.Request().Context())
		if err != nil {
			return err
		}
		currentAgentAutoUpgrade, err := settingStore.AgentAutoUpgradeEnabled(c.Request().Context())
		if err != nil {
			return err
		}
		currentCaptcha, _, err := settingStore.Captcha(c.Request().Context(), cipher)
		if err != nil {
			return err
		}
		captchaConfig, err := buildCaptchaConfig(input.Authentication.Registration, currentCaptcha)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		currentRetention, err := settingStore.JobRetention(c.Request().Context())
		if err != nil {
			return err
		}
		runtimeProviders, storedProviders, err := buildProviderConfigs(input.Authentication.Providers, currentProviders)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		enabledProviders := 0
		for _, provider := range runtimeProviders {
			if provider.Enabled {
				enabledProviders++
				if input.Authentication.RequireTOTP && provider.AutoCreateUsers {
					return echo.NewHTTPError(http.StatusBadRequest, "automatic external user creation cannot be combined with required TOTP")
				}
			}
		}
		if !input.Authentication.LocalLoginEnabled && enabledProviders == 0 {
			return echo.NewHTTPError(http.StatusBadRequest, "local login or an external provider must remain enabled")
		}
		if input.Authentication.Registration.Enabled && !input.Authentication.LocalLoginEnabled {
			return echo.NewHTTPError(http.StatusBadRequest, "public registration requires local login")
		}
		if !input.Authentication.LocalLoginEnabled && !authProvidersRuntimeEqual(currentProviders, runtimeProviders) {
			return echo.NewHTTPError(http.StatusBadRequest, "save and verify provider changes while local login remains enabled before disabling local login")
		}

		restartRequired := currentAddress != address || !reflect.DeepEqual(currentProxy, input.HTTPProxy)
		addressChanged := currentAddress != address
		settingsUpdate := settings.AdminSettingsUpdate{
			MetricsEnabled:      input.MetricsEnabled,
			MetricsToken:        input.MetricsToken,
			RequireTOTP:         input.Authentication.RequireTOTP,
			AuthProviders:       storedProviders,
			RegistrationEnabled: input.Authentication.Registration.Enabled,
			Captcha:             captchaConfig,
		}
		if addressChanged {
			settingsUpdate.AgentGatewayPublicAddress = &address
		}
		if !reflect.DeepEqual(currentProxy, input.HTTPProxy) {
			settingsUpdate.HTTPProxy = &input.HTTPProxy
		}
		if currentLocalLogin != input.Authentication.LocalLoginEnabled {
			settingsUpdate.LocalLoginEnabled = &input.Authentication.LocalLoginEnabled
		}
		if currentRetention != input.JobRetention {
			settingsUpdate.JobRetention = &input.JobRetention
		}
		if input.AgentAutoUpgradeEnabled != nil && currentAgentAutoUpgrade != *input.AgentAutoUpgradeEnabled {
			settingsUpdate.AgentAutoUpgradeEnabled = input.AgentAutoUpgradeEnabled
		}
		prepared, err := settings.PrepareAdminSettingsUpdate(
			settingsUpdate, currentProviders, currentCaptcha, cipher,
		)
		if errors.Is(err, settings.ErrInvalidMetricsToken) {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		if err != nil {
			return err
		}
		if err = persistAdminSettingsUpdate(
			c.Request().Context(), prepared, addressChanged, address, authority, gateway,
			settingStore.ApplyAdminSettingsUpdate,
		); err != nil {
			if errors.Is(err, settings.ErrInvalidMetricsToken) {
				return echo.NewHTTPError(http.StatusBadRequest, err.Error())
			}
			return err
		}

		restarting := restartRequired && input.Restart && restartControlPlane != nil
		result, err := readResponse(c, settingStore, cipher, restartRequired, restarting)
		if err != nil {
			return err
		}
		if restarting {
			go func() {
				time.Sleep(500 * time.Millisecond)
				restartControlPlane()
			}()
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

func buildProviderConfigs(inputs []authenticationProviderRequest, current []settings.AuthProviderConfig) ([]settings.AuthProviderConfig, []settings.AuthProviderConfig, error) {
	if len(inputs) > 20 {
		return nil, nil, errors.New("at most 20 authentication providers may be configured")
	}
	currentByID := make(map[string]settings.AuthProviderConfig, len(current))
	for _, provider := range current {
		currentByID[provider.ID] = provider
	}
	runtimeProviders := make([]settings.AuthProviderConfig, 0, len(inputs))
	storedProviders := make([]settings.AuthProviderConfig, 0, len(inputs))
	seenIDs := make(map[string]bool, len(inputs))
	seenNames := make(map[string]bool, len(inputs))
	for _, input := range inputs {
		if input.ID == "" {
			input.ID = uuid.NewString()
		}
		provider := settings.AuthProviderConfig{
			ID: input.ID, Type: input.Type, Preset: input.Preset, Enabled: input.Enabled,
			ProviderName: input.ProviderName, IssuerURL: input.IssuerURL,
			AuthorizationURL: input.AuthorizationURL, TokenURL: input.TokenURL,
			UserInfoURL: input.UserInfoURL, EmailURL: input.EmailURL,
			ClientID: input.ClientID, ClientSecret: input.ClientSecret,
			RedirectURL: input.RedirectURL, Scopes: input.Scopes,
			AutoCreateUsers: input.AutoCreateUsers,
		}
		if provider.ClientSecret == "" {
			provider.ClientSecret = currentByID[provider.ID].ClientSecret
		}
		if err := provider.NormalizeAndValidate(); err != nil {
			return nil, nil, fmt.Errorf("authentication provider %q: %w", provider.ProviderName, err)
		}
		nameKey := strings.ToLower(provider.ProviderName)
		if seenIDs[provider.ID] || seenNames[nameKey] {
			return nil, nil, fmt.Errorf("authentication provider IDs and names must be unique")
		}
		seenIDs[provider.ID] = true
		seenNames[nameKey] = true
		runtimeProviders = append(runtimeProviders, provider)
		if input.ClientSecret == "" {
			provider.ClientSecret = ""
		}
		storedProviders = append(storedProviders, provider)
	}
	return runtimeProviders, storedProviders, nil
}

func authProvidersRuntimeEqual(left, right []settings.AuthProviderConfig) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if !authProviderRuntimeEqual(left[index], right[index]) {
			return false
		}
	}
	return true
}

func authProviderRuntimeEqual(left, right settings.AuthProviderConfig) bool {
	return left.ID == right.ID && left.Type == right.Type && left.Preset == right.Preset &&
		left.Enabled == right.Enabled && left.ProviderName == right.ProviderName &&
		left.IssuerURL == right.IssuerURL && left.AuthorizationURL == right.AuthorizationURL &&
		left.TokenURL == right.TokenURL && left.UserInfoURL == right.UserInfoURL &&
		left.EmailURL == right.EmailURL && left.ClientID == right.ClientID &&
		left.ClientSecret == right.ClientSecret && left.RedirectURL == right.RedirectURL &&
		left.AutoCreateUsers == right.AutoCreateUsers && slices.Equal(left.Scopes, right.Scopes)
}

func readResponse(c *echo.Context, settingStore *settings.Store, cipher settings.SecretCipher, restartRequired, restarting bool) (response, error) {
	address, found, err := settingStore.AgentGatewayPublicAddress(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	if !found {
		return response{}, echo.NewHTTPError(http.StatusInternalServerError, "agent gateway public address is not configured")
	}
	proxy, _, err := settingStore.HTTPProxy(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	localEnabled, err := settingStore.LocalLoginEnabled(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	requireTOTP, err := settingStore.RequireTOTP(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	providers, _, err := settingStore.AuthProviders(c.Request().Context(), cipher)
	if err != nil {
		return response{}, err
	}
	registrationEnabled, err := settingStore.RegistrationEnabled(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	captchaConfig, _, err := settingStore.Captcha(c.Request().Context(), cipher)
	if err != nil {
		return response{}, err
	}
	retention, err := settingStore.JobRetention(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	metrics, err := settingStore.Metrics(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	agentAutoUpgradeEnabled, err := settingStore.AgentAutoUpgradeEnabled(c.Request().Context())
	if err != nil {
		return response{}, err
	}
	providerResponses := make([]authenticationProviderResponse, 0, len(providers))
	for _, provider := range providers {
		providerResponses = append(providerResponses, authenticationProviderResponse{
			ID: provider.ID, Type: provider.Type, Preset: provider.Preset,
			Enabled: provider.Enabled, ProviderName: provider.ProviderName,
			IssuerURL: provider.IssuerURL, AuthorizationURL: provider.AuthorizationURL,
			TokenURL: provider.TokenURL, UserInfoURL: provider.UserInfoURL, EmailURL: provider.EmailURL,
			ClientID: provider.ClientID, ClientSecretConfigured: provider.SecretConfigured,
			RedirectURL: provider.RedirectURL, Scopes: provider.Scopes,
			AutoCreateUsers: provider.AutoCreateUsers,
		})
	}
	return response{
		AgentGatewayPublicAddress: address,
		HTTPProxy:                 proxy,
		JobRetention:              retention,
		AgentAutoUpgradeEnabled:   agentAutoUpgradeEnabled,
		MetricsEnabled:            metrics.Enabled,
		MetricsTokenConfigured:    metrics.TokenHash != "",
		Authentication: authenticationResponse{
			LocalLoginEnabled: localEnabled,
			RequireTOTP:       requireTOTP,
			Registration: registrationResponse{
				Enabled: registrationEnabled, CaptchaProvider: captchaConfig.Provider,
				CaptchaSiteKey: captchaConfig.SiteKey, SecretConfigured: captchaConfig.SecretConfigured,
			},
			Providers: providerResponses,
		},
		RestartRequired: restartRequired,
		Restarting:      restarting,
	}, nil
}

func updateLogServer(store *settings.Store, cipher settings.SecretCipher, logs *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if logs == nil || cipher == nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "analytics unavailable")
		}
		var input struct {
			DatabaseSecret string `json:"database_secret"`
			Remove         bool   `json:"remove"`
			DefaultDays    *int   `json:"default_retention_days"`
			ExternalDays   *int   `json:"external_retention_days"`
		}
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid log storage settings")
		}
		ctx := c.Request().Context()
		var err error
		switch {
		case input.Remove && input.DatabaseSecret == "" && input.DefaultDays == nil && input.ExternalDays == nil:
			err = logs.UpdateLogServer(ctx, store, cipher, "", nil)
		case !input.Remove && input.DatabaseSecret != "" && input.DefaultDays == nil:
			err = logs.UpdateLogServer(ctx, store, cipher, input.DatabaseSecret, input.ExternalDays)
		case !input.Remove && input.DatabaseSecret == "" && input.DefaultDays != nil && input.ExternalDays == nil:
			err = logs.UpdateRawRetention(ctx, store, false, *input.DefaultDays)
		case !input.Remove && input.DatabaseSecret == "" && input.DefaultDays == nil && input.ExternalDays != nil:
			err = logs.UpdateRawRetention(ctx, store, true, *input.ExternalDays)
		default:
			return echo.NewHTTPError(http.StatusBadRequest, "update one database at a time")
		}
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		return types.JSON(c, http.StatusOK, logs.LogServerStatus())
	}
}

func testLogServer(cipher settings.SecretCipher, logs *analytics.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if logs == nil {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "analytics unavailable")
		}
		var input struct {
			DatabaseSecret string `json:"database_secret"`
		}
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		result, err := logs.TestLogServer(c.Request().Context(), cipher, input.DatabaseSecret)
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}
		return types.JSON(c, http.StatusOK, result)
	}
}
