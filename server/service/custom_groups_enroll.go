package service

// CUSTOM: groups. An enroll secret can be linked to a group: a device that enrolls with
// that secret is put in the group. This is what Fleet Premium does with one secret per
// fleet; here it only decides the device's group, in our own tables.
//
// Our table stores the SHA-256 of the secret, not a second copy of it. The link follows
// the secret's value: change or delete the secret in Fleet and the link is gone, because
// nothing matches the stored hash any more.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/jmoiron/sqlx"
)

const customGroupsOnEnrollTimeout = 5 * time.Second

// One secret per group and one group per secret.
const customGroupEnrollSecretsTable = `
CREATE TABLE IF NOT EXISTS custom_group_enroll_secrets (
  group_id      INT UNSIGNED NOT NULL,
  secret_sha256 CHAR(64) COLLATE utf8mb4_unicode_ci NOT NULL,
  updated_at    TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (group_id),
  UNIQUE KEY idx_custom_group_enroll_secrets_secret (secret_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`

// customEnrollSecretID is how a secret is referred to in our table and our API. It matches
// MySQL's SHA2(secret, 256).
func customEnrollSecretID(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

var customEnrollSecretIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func attachCustomGroupEnrollSecretRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/groups/enroll_secrets", customListGroupEnrollSecretsEndpoint, nil)
	ue.PUT("/api/_version_/fleet/custom/groups/{id:[0-9]+}/enroll_secret", customSetGroupEnrollSecretEndpoint, customSetGroupEnrollSecretRequest{})
}

type customGroupEnrollSecret struct {
	ID        string    `json:"id" db:"id"`
	Secret    string    `json:"secret" db:"secret"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
	// GroupID is the group devices land in when they enroll with this secret, if any.
	GroupID *uint `json:"group_id" db:"group_id"`
}

type customGroupEnrollSecretsResponse struct {
	Secrets []customGroupEnrollSecret `json:"enroll_secrets"`
	Err     error                     `json:"error,omitempty"`
}

func (r customGroupEnrollSecretsResponse) Error() error { return r.Err }

type customSetGroupEnrollSecretRequest struct {
	ID uint `url:"id"`
	// SecretID is the id from the list; nil or empty removes the group's secret.
	SecretID *string `json:"secret_id"`
}

// customListGroupEnrollSecretsEndpoint lists Fleet's global enroll secrets with the group
// each one is linked to. It returns the secrets themselves, so it asks for the same
// permission as Fleet's own enroll secret endpoint.
func customListGroupEnrollSecretsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customGroupsAuthorize(ctx, &fleet.EnrollSecret{}, fleet.ActionRead); err != nil {
		return customGroupEnrollSecretsResponse{Err: err}, nil
	}
	secrets := []customGroupEnrollSecret{}
	// enroll_secrets is Fleet's table; it is only read here.
	err := sqlx.SelectContext(ctx, customGroups.db, &secrets, `
SELECT SHA2(es.secret, 256) AS id, es.secret, es.created_at, g.id AS group_id
FROM enroll_secrets es
LEFT JOIN custom_group_enroll_secrets ges ON ges.secret_sha256 = SHA2(es.secret, 256)
LEFT JOIN custom_groups g ON g.id = ges.group_id
WHERE es.team_id IS NULL
ORDER BY es.created_at, es.secret`)
	if err != nil {
		return customGroupEnrollSecretsResponse{Err: ctxerr.Wrap(ctx, err, "select enroll secrets")}, nil
	}
	return customGroupEnrollSecretsResponse{Secrets: secrets}, nil
}

func customSetGroupEnrollSecretEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetGroupEnrollSecretRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	if err := customGroups.authz.Authorize(ctx, &fleet.EnrollSecret{}, fleet.ActionRead); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	group, err := customGroupsGet(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}

	secretID := ""
	if req.SecretID != nil {
		secretID = *req.SecretID
	}
	if secretID == "" {
		res, err := customGroups.db.ExecContext(ctx, `DELETE FROM custom_group_enroll_secrets WHERE group_id = ?`, group.ID)
		if err != nil {
			return customGroupResponse{Err: ctxerr.Wrap(ctx, err, "remove group enroll secret")}, nil
		}
		customGroupsLog(ctx, "group enroll secret removed", "group_id", group.ID)
		if removed, _ := res.RowsAffected(); removed > 0 {
			customLog(ctx, svc, customLogGroupSecretUnlinked, customLogDetails{"group_id": group.ID, "group_name": group.Name})
		}
	} else {
		var linked bool // only for the log entry
		if err := sqlx.GetContext(ctx, customGroups.db, &linked,
			`SELECT EXISTS (SELECT 1 FROM custom_group_enroll_secrets WHERE group_id = ? AND secret_sha256 = ?)`, group.ID, secretID); err != nil {
			customGroupsLogError(ctx, "look up a group's enroll secret", err, "group_id", group.ID)
		}
		if err := customGroupsLinkEnrollSecret(ctx, group, secretID); err != nil {
			return customGroupResponse{Err: err}, nil
		}
		// Neither the secret nor its hash is logged: a short hand-typed secret could be guessed from the hash.
		customGroupsLog(ctx, "group enroll secret set", "group_id", group.ID)
		if !linked {
			customLog(ctx, svc, customLogGroupSecretLinked, customLogDetails{"group_id": group.ID, "group_name": group.Name})
		}
	}

	detail, err := customGroupsDetail(ctx, group.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

func customGroupsLinkEnrollSecret(ctx context.Context, group *customGroup, secretID string) error {
	if !customEnrollSecretIDPattern.MatchString(secretID) {
		return fleet.NewInvalidArgumentError("secret_id", "is not an enroll secret id")
	}
	var exists bool
	err := sqlx.GetContext(ctx, customGroups.db, &exists,
		`SELECT EXISTS (SELECT 1 FROM enroll_secrets WHERE team_id IS NULL AND SHA2(secret, 256) = ?)`, secretID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "check enroll secret")
	}
	if !exists {
		return fleet.NewInvalidArgumentError("secret_id", "this enroll secret does not exist any more")
	}

	var other string
	err = sqlx.GetContext(ctx, customGroups.db, &other, `
SELECT g.name FROM custom_group_enroll_secrets ges JOIN custom_groups g ON g.id = ges.group_id
WHERE ges.secret_sha256 = ? AND ges.group_id <> ?`, secretID, group.ID)
	switch {
	case err == nil:
		return &fleet.ConflictError{Message: fmt.Sprintf("This enroll secret already puts devices in %q.", other)}
	case !errors.Is(err, sql.ErrNoRows):
		return ctxerr.Wrap(ctx, err, "check enroll secret use")
	}

	err = common_mysql.WithTxx(ctx, customGroups.db, func(tx sqlx.ExtContext) error {
		// Also clears a row left behind by a deleted group for the same secret.
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM custom_group_enroll_secrets WHERE group_id = ? OR secret_sha256 = ?`, group.ID, secretID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO custom_group_enroll_secrets (group_id, secret_sha256) VALUES (?, ?)`, group.ID, secretID)
		return err
	}, customGroups.logger)
	return ctxerr.Wrap(ctx, err, "save group enroll secret")
}

// customGroupsOnEnroll is called by Fleet's two enrollment paths (the agent and osquery
// each enroll, with the same secret) once the host exists. A host that is in a group keeps
// it, so moving a device by hand is not undone when it enrolls again. "No group" is not
// remembered, though: a device that was taken out of its group goes back in if it ever
// enrolls again with the linked secret.
// It must never fail an enrollment, so errors are only logged.
func customGroupsOnEnroll(ctx context.Context, hostID uint, enrollSecret string) {
	// This is our one hook at enrolment, so the erase feature hangs on it too.
	customErasesOnEnroll(ctx, hostID)
	if !fleet.CustomGroupsReady.Load() || customGroups.db == nil || hostID == 0 || enrollSecret == "" {
		return
	}
	// The host is enrolled at this point whatever the client does next, so a dropped
	// connection must not leave it without its group.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), customGroupsOnEnrollTimeout)
	defer cancel()
	res, err := customGroups.db.ExecContext(ctx, `
INSERT IGNORE INTO custom_group_hosts (host_id, group_id)
SELECT ?, g.id FROM custom_group_enroll_secrets ges JOIN custom_groups g ON g.id = ges.group_id
WHERE ges.secret_sha256 = ?`, hostID, customEnrollSecretID(enrollSecret))
	if err != nil {
		customGroupsLogError(ctx, "put enrolling host in its group", err, "host_id", hostID)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		customGroupsLog(ctx, "host put in a group by its enroll secret", "host_id", hostID)
		customGroupsMarkChanged(ctx)
	}
}
