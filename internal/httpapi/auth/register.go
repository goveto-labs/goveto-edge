package auth

import (
	"net/http"
	"strings"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/captcha"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/password"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

type registerRequest struct {
	Email        string `json:"email"`
	Password     string `json:"password"`
	Name         string `json:"name"`
	CaptchaToken string `json:"captcha_token"`
}

type captchaPublicResponse struct {
	Provider string `json:"provider"`
	SiteKey  string `json:"site_key"`
}
type registrationConfigResponse struct {
	Enabled bool                   `json:"enabled"`
	Captcha *captchaPublicResponse `json:"captcha,omitempty"`
}

// @summary Register
// @description Create a new user account when registration is enabled; requires captcha.
// @Tags auth
func register(db *client.Client, settingStore *settings.Store, cipher settings.SecretCipher, verifier *captcha.Verifier) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		initialized, err := settingStore.Initialized(ctx)
		if err != nil {
			return err
		}
		if !initialized {
			return echo.NewHTTPError(http.StatusConflict, "instance initialization is required")
		}
		enabled, err := settingStore.RegistrationEnabled(ctx)
		if err != nil {
			return err
		}
		if !enabled {
			return echo.NewHTTPError(http.StatusForbidden, "registration is disabled")
		}
		localLoginEnabled, err := settingStore.LocalLoginEnabled(ctx)
		if err != nil {
			return err
		}
		if !localLoginEnabled {
			return echo.NewHTTPError(http.StatusForbidden, "registration is disabled")
		}

		var input registerRequest
		if err := c.Bind(&input); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid request body")
		}
		input.Email = strings.ToLower(strings.TrimSpace(input.Email))
		input.Name = strings.TrimSpace(input.Name)
		audit.SetActor(c, "", input.Email)
		audit.SetResourceID(c, input.Email)
		if input.Email == "" || input.Name == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "email and name are required")
		}
		if err := password.Validate(input.Password); err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, err.Error())
		}

		captchaConfig, found, err := settingStore.Captcha(ctx, cipher)
		if err != nil {
			return err
		}
		if !found || captchaConfig.Provider == "" || captchaConfig.SiteKey == "" || captchaConfig.SecretKey == "" {
			return echo.NewHTTPError(http.StatusServiceUnavailable, "captcha is not configured")
		}
		valid, err := verifier.Verify(ctx, captchaConfig.Provider, captchaConfig.SecretKey, input.CaptchaToken, c.RealIP())
		if err != nil {
			return echo.NewHTTPError(http.StatusBadGateway, "captcha verification failed")
		}
		if !valid {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid captcha")
		}

		existing, err := storage.Optional(db.User.FindUnique(ctx, query.User.Email.Equals(input.Email)))
		if err != nil {
			return err
		}
		if existing != nil {
			return echo.NewHTTPError(http.StatusConflict, "email is already registered")
		}

		hash, err := password.Hash(input.Password)
		if err != nil {
			return err
		}
		user, err := db.User.Create().Set(
			query.User.Email.Set(input.Email),
			query.User.PasswordHash.Set(hash),
			query.User.Name.Set(input.Name),
			query.User.Role.Set(model.UserRoleVIEWER),
			query.User.Status.Set(model.UserStatusACTIVE),
		).Do(ctx)
		if err != nil {
			return err
		}
		response := userResponse{ID: user.Id, Email: user.Email, Name: user.Name, Role: user.Role, Status: user.Status}
		audit.SetActor(c, user.Id, user.Email)
		audit.SetResourceID(c, user.Id)
		audit.SetChange(c, nil, response)
		return types.JSON(c, http.StatusCreated, response)
	}
}

// @summary Registration config
// @description Return whether registration is enabled and public captcha settings.
// @Tags auth
func registrationConfig(settingStore *settings.Store, cipher settings.SecretCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		enabled, err := settingStore.RegistrationEnabled(ctx)
		if err != nil {
			return err
		}
		localLoginEnabled, err := settingStore.LocalLoginEnabled(ctx)
		if err != nil {
			return err
		}
		config, found, err := settingStore.Captcha(ctx, cipher)
		if err != nil {
			return err
		}
		complete := found && config.Provider != "" && config.SiteKey != "" && config.SecretConfigured
		response := registrationConfigResponse{Enabled: enabled && localLoginEnabled && complete}
		if response.Enabled {
			response.Captcha = &captchaPublicResponse{Provider: config.Provider, SiteKey: config.SiteKey}
		}
		return types.JSON(c, http.StatusOK, response)
	}
}
