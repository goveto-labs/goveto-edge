package nodes

import (
	"net/http"

	"github.com/labstack/echo/v5"
	"golang.org/x/crypto/ssh"

	"goveto-edge/internal/audit"
	"goveto-edge/internal/httpapi/types"
	nodedomain "goveto-edge/internal/node"
	"goveto-edge/internal/storage"
	"goveto-edge/internal/storage/gen/client"
	"goveto-edge/internal/storage/gen/model"
	"goveto-edge/internal/storage/gen/query"
)

func mapHostKeyAPIError(err error) error {
	switch {
	case nodedomain.IsHostKeyMismatch(err):
		return types.Error(http.StatusConflict, types.CodeSSHHostKeyChanged, err.Error())
	case nodedomain.IsHostKeyNotPinned(err):
		return types.Error(http.StatusConflict, types.CodeSSHHostKeyRequired, err.Error())
	default:
		return nil
	}
}

func loadNodeSSHReference(
	c *echo.Context,
	db *client.Client,
) (*model.Node, nodedomain.SSHInstallReference, error) {
	ctx := c.Request().Context()
	node, err := storage.Optional(db.Node.FindUnique(ctx, query.Node.Id.Equals(c.Param("node_id"))))
	if err != nil {
		return nil, nodedomain.SSHInstallReference{}, err
	}
	if node == nil || node.ClusterId != c.Param("cluster_id") {
		return nil, nodedomain.SSHInstallReference{}, echo.NewHTTPError(http.StatusNotFound, "node not found")
	}
	if node.SshCredentialId == nil || node.SshHost == nil || node.SshPort == nil {
		return nil, nodedomain.SSHInstallReference{}, echo.NewHTTPError(http.StatusConflict, "node SSH installation configuration is missing")
	}
	sshInput := nodedomain.SSHInstallReference{
		EntryIP:      *node.SshHost,
		Port:         uint16(*node.SshPort),
		CredentialID: *node.SshCredentialId,
	}
	if err := sshInput.Validate(); err != nil {
		return nil, nodedomain.SSHInstallReference{}, echo.NewHTTPError(http.StatusBadRequest, err.Error())
	}
	return node, sshInput, nil
}

func capturePresentedHostKey(c *echo.Context, sshInput nodedomain.SSHInstallReference) (ssh.PublicKey, error) {
	hostKey, err := nodedomain.ProbeHostKey(c.Request().Context(), sshInput.EntryIP, sshInput.Port)
	if err != nil {
		return nil, echo.NewHTTPError(http.StatusBadGateway, "SSH host key probe failed: "+err.Error())
	}
	return hostKey, nil
}

// @summary Preview node SSH host key
// @description Connect to the node and return the currently presented SSH host key without pinning it.
// @Tags nodes
func previewSSHHostKey(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		node, sshInput, err := loadNodeSSHReference(c, db)
		if err != nil {
			return err
		}
		hostKey, err := capturePresentedHostKey(c, sshInput)
		if err != nil {
			return err
		}
		before, err := nodedomain.LoadPinnedHostKey(c.Request().Context(), db, node.Id)
		if err != nil {
			return err
		}
		keyType, publicKey, fingerprint := nodedomain.DescribeHostKey(hostKey)
		preview := types.NodeSSHHostKeyPreview{
			KeyType:           keyType,
			PublicKey:         publicKey,
			FingerprintSHA256: fingerprint,
		}
		if before != nil {
			preview.PinnedFingerprintSHA256 = before.FingerprintSha256
			preview.MatchesPin = before.PublicKey == publicKey
		}
		return types.JSON(c, http.StatusOK, preview)
	}
}

// @summary Re-trust node SSH host key
// @description Pin the presented key only if it matches the confirmed SHA256 fingerprint.
// @Tags nodes
func trustSSHHostKey(db *client.Client) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var input struct {
			Expected string `json:"expected_fingerprint"`
		}
		if err := c.Bind(&input); err != nil || input.Expected == "" {
			return echo.NewHTTPError(http.StatusBadRequest, "expected fingerprint required")
		}
		ctx := c.Request().Context()
		node, sshInput, err := loadNodeSSHReference(c, db)
		if err != nil {
			return err
		}
		before, err := nodedomain.LoadPinnedHostKey(ctx, db, node.Id)
		if err != nil {
			return err
		}
		hostKey, err := capturePresentedHostKey(c, sshInput)
		if err != nil {
			return err
		}
		if err := nodedomain.VerifyFingerprint(hostKey, input.Expected); err != nil {
			return mapHostKeyAPIError(err)
		}
		pinned, err := nodedomain.PinHostKey(ctx, db, node.Id, hostKey)
		if err != nil {
			return err
		}
		after := types.NewNodeSSHHostKey(pinned)
		audit.SetResourceID(c, node.Id)
		if before != nil {
			beforeView := types.NewNodeSSHHostKey(before)
			audit.SetChange(c, beforeView, after)
		} else {
			audit.SetChange(c, nil, after)
		}
		return types.JSON(c, http.StatusOK, after)
	}
}
