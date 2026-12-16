package auth

import (
	"net/http"
	"time"

	"github.com/labstack/echo/v5"

	"goveto-edge/internal/audit"
	authn "goveto-edge/internal/auth"
	"goveto-edge/internal/httpapi/types"
	"goveto-edge/internal/node"
	"goveto-edge/internal/password"
	"goveto-edge/internal/settings"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

// The browser receives only a challenge identifier and an independent HttpOnly
// binding. The session is issued after consuming the single-use Redis state.
func startExternalTOTP(c *echo.Context, sessions *authn.SessionStore, uid string, login authn.ExternalAuthState) error {
	id, err := randomURLToken(32)
	if err != nil {
		return err
	}
	binding, err := randomURLToken(32)
	if err != nil {
		return err
	}
	state := "totp:" + id
	pending := authn.ExternalAuthState{TOTPUserID: uid, ProviderID: login.ProviderID, ReturnPath: validReturnPath(login.ReturnPath)}
	if err = sessions.StoreExternalAuthState(c.Request().Context(), state, pending, binding); err != nil {
		return err
	}
	sessions.SetExternalAuthBindingCookie(c, state, binding)
	return c.Redirect(http.StatusFound, "/login?sso_totp="+id)
}

func externalTOTP(db *client.Client, sessions *authn.SessionStore, cipher *node.CredentialCipher) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input struct {
			Challenge string `json:"challenge"`
			Code      string `json:"code"`
		}
		if err := c.Bind(&input); err != nil || input.Challenge == "" || input.Code == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "challenge and code required")
		}
		ctx := c.Request().Context()
		state := "totp:" + input.Challenge
		binding := sessions.ExternalAuthBinding(c, state)
		denied := echo.NewHTTPError(http.StatusUnauthorized, "Verification failed. Start single sign-on again.")
		if binding == "" {
			return denied
		}
		sessions.ClearExternalAuthBindingCookie(c, state)
		pending, err := sessions.ConsumeExternalAuthState(ctx, state, binding)
		if err != nil || pending.TOTPUserID == "" {
			return denied
		}
		user, err := storage.Optional(db.User.FindUnique(ctx, query.User.Id.Equals(pending.TOTPUserID)))
		if err != nil {
			return err
		}
		if user == nil || user.Status != model.UserStatusACTIVE || !hasTOTP(user) || (user.LockedUntil != nil && time.Now().Before(*user.LockedUntil)) {
			return denied
		}
		valid, err := verifySecondFactor(ctx, db, sessions, cipher, user, input.Code)
		if err != nil {
			return err
		}
		if !valid {
			if err := recordLoginFailure(ctx, db, user.Id); err != nil {
				return err
			}
			return denied
		}
		if err := finishExternalLogin(c, db, sessions, user.Id); err != nil {
			return err
		}
		audit.SetActor(c, user.Id, user.Email)
		audit.SetResourceID(c, user.Id)
		audit.SetChange(c, nil, map[string]string{"provider_id": pending.ProviderID})
		return types.JSON(c, http.StatusOK, map[string]string{"return_to": validReturnPath(pending.ReturnPath)})
	}
}

func finishExternalLogin(c *echo.Context, db *client.Client, sessions *authn.SessionStore, uid string) error {
	ctx := c.Request().Context()
	if _, err := db.User.Update().Where(query.User.Id.Equals(uid)).Set(
		query.User.FailedLoginAttempts.Set(0), query.User.LastFailedLoginAt.SetNull(),
		query.User.LockedUntil.SetNull(), query.User.LastLoginAt.Set(time.Now().UTC()),
	).DoMany(ctx); err != nil {
		return err
	}
	token, err := sessions.Create(ctx, uid, authn.SessionMetadata{IPAddress: c.RealIP(), UserAgent: c.Request().UserAgent()})
	if err != nil {
		return echo.NewHTTPError(http.StatusServiceUnavailable, "session storage unavailable")
	}
	return sessions.SetCookie(c, token)
}

func requireIdentityVerification(db *client.Client, sessions *authn.SessionStore, cipher *node.CredentialCipher) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			var input struct {
				Password string `json:"password"`
				Code     string `json:"code"`
			}
			if err := c.Bind(&input); err != nil || (input.Password == "" && input.Code == "") {
				return echo.NewHTTPError(http.StatusBadRequest, "identity verification required")
			}
			user, err := currentUser(c, db)
			if err != nil {
				return err
			}
			var valid bool
			if hasTOTP(user) {
				valid, err = verifySecondFactor(c.Request().Context(), db, sessions, cipher, user, input.Code)
				if err != nil {
					return err
				}
			} else {
				valid = input.Password != "" && password.Verify(user.PasswordHash, input.Password)
			}
			if !valid {
				return echo.NewHTTPError(http.StatusUnauthorized, "identity verification failed")
			}
			return next(c)
		}
	}
}

func listIdentities(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		identities, err := db.ExternalIdentity.Query().Where(query.ExternalIdentity.UserId.Equals(authn.CurrentUID(c))).Do(c.Request().Context())
		if err != nil {
			return err
		}
		result := make([]map[string]string, 0, len(identities))
		for _, identity := range identities {
			result = append(result, map[string]string{"id": identity.Id, "provider_id": identity.ProviderId, "email": identity.Email, "issuer": identity.Issuer})
		}
		return types.JSON(c, http.StatusOK, result)
	}
}

func unlinkIdentity(db *client.Client, sessions *authn.SessionStore, store *settings.Store) echo.HandlerFunc {
	return func(c *echo.Context) error {
		ctx := c.Request().Context()
		uid, id := authn.CurrentUID(c), c.Param("identity_id")
		local, err := store.LocalLoginEnabled(ctx)
		if err != nil {
			return err
		}
		err = db.Tx(ctx, func(tx *client.Client) error {
			if _, err := tx.RawExec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "unlink:"+uid); err != nil {
				return err
			}
			n, err := tx.ExternalIdentity.Delete().Where(query.ExternalIdentity.AND(query.ExternalIdentity.Id.Equals(id), query.ExternalIdentity.UserId.Equals(uid))).DoMany(ctx)
			if err != nil {
				return err
			}
			if n == 0 {
				return echo.NewHTTPError(http.StatusNotFound, "identity not found")
			}
			if !local {
				count, err := tx.ExternalIdentity.Query().Where(query.ExternalIdentity.UserId.Equals(uid)).Count(ctx)
				if err != nil {
					return err
				}
				if count == 0 {
					return echo.NewHTTPError(http.StatusConflict, "link another identity before removing your last sign-in method")
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		audit.SetResourceID(c, id)
		audit.SetChange(c, map[string]string{"identity_id": id}, nil)
		if err = sessions.RevokeAll(ctx, uid, authn.CurrentSessionID(c)); err != nil {
			return err
		}
		return c.NoContent(http.StatusNoContent)
	}
}
