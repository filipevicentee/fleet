package service

// CUSTOM: groups. Device groups: a host is in at most one group, and a policy assigned to
// one or more groups applies only to the hosts in those groups. A policy with no group
// applies to every host, as in stock Fleet. A policy's own platform setting keeps working,
// so one group can hold Macs and PCs.
//
// This does not use Fleet's label targeting for policies (a Premium feature). The groups,
// their hosts and their policies are in our own tables, and two hooks in the datastore add
// the group condition to the queries that decide which policies apply to a host
// (server/datastore/mysql/custom_groups.go). Fleet's own code then does the rest: results
// for policies outside a host's scope are discarded, and stored results that fell out of
// scope are removed at the host's next report (we also remove them ourselves, a while
// after the assignments stopped changing; see "Keeping stored policy results").

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/fleetdm/fleet/v4/server/ptr"
	mysql_driver "github.com/go-sql-driver/mysql"
	"github.com/jmoiron/sqlx"
)

const (
	customGroupNameMaxLen        = 100
	customGroupDescriptionMaxLen = 255
	customGroupMaxHostsPerCall   = 1000
	customGroupsLoopEvery        = time.Minute
	customGroupsSweepBatch       = 5000
	// customGroupsSettleTime is how long the group assignments must have been left alone
	// before stored policy results that fell out of scope are removed. While IT is still
	// arranging groups (ticking a policy first, adding its devices a moment later) nothing
	// is removed, so a device that ends up in scope keeps the result it already had.
	customGroupsSettleTime = 15 * time.Minute
)

// customGroups holds the feature's dependencies, captured at startup like customHostNames.
var customGroups struct {
	db     *sqlx.DB
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
}

// InitCustomGroups is called once at startup by InitCustom.
func InitCustomGroups(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom groups: create authorizer, feature disabled", "err", err)
		return
	}
	customGroups.db = dbConns.Primary
	customGroups.ds = ds
	customGroups.authz = authorizer
	customGroups.logger = logger

	tablesReady := true
	if err := customGroupsEnsureTables(ctx, dbConns.Primary); err != nil {
		// Until the tables exist the switch stays off: policies apply to every host, as in stock Fleet.
		logger.ErrorContext(ctx, "custom groups: create tables", "err", err)
		tablesReady = false
	} else {
		fleet.CustomGroupsReady.Store(true)
	}
	go customGroupsLoop(ctx, dbConns.Primary, tablesReady, logger)
}

// customGroupsLoop retries creating the tables if that failed at startup, and once a
// minute checks whether stored policy results are due for a clean-up.
func customGroupsLoop(ctx context.Context, db *sqlx.DB, tablesReady bool, logger *slog.Logger) {
	ticker := time.NewTicker(customGroupsLoopEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if ctx.Err() != nil {
			return // stopped in the same moment the minute was up
		}
		if !tablesReady {
			if err := customGroupsEnsureTables(ctx, db); err != nil {
				logger.ErrorContext(ctx, "custom groups: create tables", "err", err)
				continue
			}
			tablesReady = true
			fleet.CustomGroupsReady.Store(true)
		}
		if _, err := customGroupsSweepIfSettled(ctx, customGroupsSettleTime); err != nil {
			logger.ErrorContext(ctx, "custom groups: clean up stored policy results", "err", err)
		}
	}
}

// customGroupsEnsureTables creates all our tables. The datastore hooks reference two of
// them, so the feature is only switched on when every one of them exists.
func customGroupsEnsureTables(ctx context.Context, db *sqlx.DB) error {
	for _, stmt := range []string{`
CREATE TABLE IF NOT EXISTS custom_groups (
  id          INT UNSIGNED NOT NULL AUTO_INCREMENT,
  name        VARCHAR(100) COLLATE utf8mb4_unicode_ci NOT NULL,
  description VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  created_at  TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  updated_at  TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id),
  UNIQUE KEY idx_custom_groups_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_group_hosts (
  host_id    INT UNSIGNED NOT NULL,
  group_id   INT UNSIGNED NOT NULL,
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (host_id),
  KEY idx_custom_group_hosts_group (group_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_group_policies (
  policy_id  INT UNSIGNED NOT NULL,
  group_id   INT UNSIGNED NOT NULL,
  created_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (policy_id, group_id),
  KEY idx_custom_group_policies_group (group_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`, `
CREATE TABLE IF NOT EXISTS custom_group_state (
  id            TINYINT UNSIGNED NOT NULL,
  version       BIGINT UNSIGNED NOT NULL DEFAULT 0,
  swept_version BIGINT UNSIGNED NOT NULL DEFAULT 0,
  changed_at    TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		customGroupEnrollSecretsTable,
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return ctxerr.Wrap(ctx, err, "create custom group tables")
		}
	}
	return nil
}

// customNoGroupID stands for the devices that are in no group, where a policy or an app says
// which devices it is for (custom_group_policies, custom_app_groups). Group IDs start at 1.
// Nothing picked at all means every device, in a group or not.
const (
	customNoGroupID   uint = 0
	customNoGroupName      = "Devices with no group"
)

// customGroupsOfHostSQL is the group a host is in, or customNoGroupID. host is a column. A
// row left behind by a deleted group does not count.
func customGroupsOfHostSQL(host string) string {
	return `COALESCE((SELECT hg.id FROM custom_group_hosts hgh JOIN custom_groups hg ON hg.id = hgh.group_id WHERE hgh.host_id = ` + host + `), 0)`
}

// customGroupsPolicyAppliesSQL says whether a policy is for a host, both given as columns:
// the same rule as customGroupPolicyScopeSQL (server/datastore/mysql/custom_groups.go).
func customGroupsPolicyAppliesSQL(policy, host string) string {
	return `(NOT EXISTS (SELECT 1 FROM custom_group_policies gp WHERE gp.policy_id = ` + policy + `)
  OR EXISTS (SELECT 1 FROM custom_group_policies gp WHERE gp.policy_id = ` + policy + ` AND gp.group_id = ` + customGroupsOfHostSQL(host) + `))`
}

////////////////////////////////////////////////////////////////////////////////
// Types
////////////////////////////////////////////////////////////////////////////////

type customGroup struct {
	ID          uint   `json:"id" db:"id"`
	Name        string `json:"name" db:"name"`
	Description string `json:"description" db:"description"`
	// HostCount and PolicyCount only count hosts and policies that still exist in Fleet.
	HostCount   uint `json:"host_count" db:"host_count"`
	PolicyCount uint `json:"policy_count" db:"policy_count"`
	// HasEnrollSecret says whether an enroll secret that still exists puts devices in this group.
	HasEnrollSecret bool `json:"has_enroll_secret" db:"has_enroll_secret"`
}

type customGroupHost struct {
	ID             uint   `json:"id" db:"id"`
	DisplayName    string `json:"display_name" db:"-"`
	Hostname       string `json:"hostname" db:"hostname"`
	Platform       string `json:"platform" db:"platform"`
	HardwareSerial string `json:"hardware_serial" db:"hardware_serial"`
	ComputerName   string `json:"-" db:"computer_name"`
	HardwareModel  string `json:"-" db:"hardware_model"`
	CustomName     string `json:"-" db:"custom_name"`
}

type customGroupDetail struct {
	customGroup
	PolicyIDs []uint            `json:"policy_ids"`
	Hosts     []customGroupHost `json:"hosts"`
}

// customGroupRef is the short form used where only the group's identity is needed.
type customGroupRef struct {
	ID   uint   `json:"id" db:"id"`
	Name string `json:"name" db:"name"`
}

type customGroupNotFound struct{}

func (customGroupNotFound) Error() string       { return "Group not found." }
func (customGroupNotFound) IsNotFound() bool    { return true }
func (customGroupNotFound) IsClientError() bool { return true }

////////////////////////////////////////////////////////////////////////////////
// Endpoints (registered by attachCustomRoutes in custom.go)
////////////////////////////////////////////////////////////////////////////////

func attachCustomGroupRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/groups", customListGroupsEndpoint, nil)
	ue.POST("/api/_version_/fleet/custom/groups", customCreateGroupEndpoint, customCreateGroupRequest{})
	// One call for the screens that show a group next to every host or policy.
	ue.GET("/api/_version_/fleet/custom/groups/assignments", customGroupAssignmentsEndpoint, nil)
	ue.GET("/api/_version_/fleet/custom/groups/{id:[0-9]+}", customGetGroupEndpoint, customGroupRequest{})
	ue.PATCH("/api/_version_/fleet/custom/groups/{id:[0-9]+}", customModifyGroupEndpoint, customModifyGroupRequest{})
	ue.DELETE("/api/_version_/fleet/custom/groups/{id:[0-9]+}", customDeleteGroupEndpoint, customGroupRequest{})
	ue.PUT("/api/_version_/fleet/custom/groups/{id:[0-9]+}/policies", customSetGroupPoliciesEndpoint, customSetGroupPoliciesRequest{})
	ue.POST("/api/_version_/fleet/custom/groups/{id:[0-9]+}/hosts", customAddGroupHostsEndpoint, customAddGroupHostsRequest{})
	ue.PUT("/api/_version_/fleet/custom/policies/{id:[0-9]+}/groups", customSetPolicyGroupsEndpoint, customSetPolicyGroupsRequest{})
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/group", customGetHostGroupEndpoint, customGroupRequest{})
	ue.PUT("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/group", customSetHostGroupEndpoint, customSetHostGroupRequest{})
	attachCustomGroupEnrollSecretRoutes(ue)
}

type customGroupRequest struct {
	ID uint `url:"id"`
}

type customCreateGroupRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type customModifyGroupRequest struct {
	ID          uint    `url:"id"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

type customSetGroupPoliciesRequest struct {
	ID        uint   `url:"id"`
	PolicyIDs []uint `json:"policy_ids"`
}

type customSetPolicyGroupsRequest struct {
	ID uint `url:"id"`
	// GroupIDs may hold customNoGroupID. Empty: the policy applies to every device.
	GroupIDs []uint `json:"group_ids"`
}

type customPolicyGroupsResponse struct {
	PolicyID uint   `json:"policy_id,omitempty"`
	GroupIDs []uint `json:"group_ids"`
	Err      error  `json:"error,omitempty"`
}

func (r customPolicyGroupsResponse) Error() error { return r.Err }

type customAddGroupHostsRequest struct {
	ID      uint   `url:"id"`
	HostIDs []uint `json:"host_ids"`
}

type customSetHostGroupRequest struct {
	ID uint `url:"id"`
	// GroupID nil (or 0) takes the host out of its group.
	GroupID *uint `json:"group_id"`
}

type customGroupsResponse struct {
	Groups []customGroup `json:"groups"`
	Err    error         `json:"error,omitempty"`
}

func (r customGroupsResponse) Error() error { return r.Err }

type customGroupResponse struct {
	Group *customGroupDetail `json:"group,omitempty"`
	Err   error              `json:"error,omitempty"`
}

func (r customGroupResponse) Error() error { return r.Err }

type customGroupAssignmentsResponse struct {
	// HostGroups maps a host ID to its group ID.
	HostGroups map[uint]uint `json:"host_groups"`
	// PolicyGroups maps a policy ID to the IDs of its groups, with customNoGroupID for the hosts
	// in no group. A policy that is absent applies to every host.
	PolicyGroups map[uint][]uint `json:"policy_groups"`
	Err          error           `json:"error,omitempty"`
}

func (r customGroupAssignmentsResponse) Error() error { return r.Err }

type customHostGroupResponse struct {
	HostID uint            `json:"host_id"`
	Group  *customGroupRef `json:"group"`
	Err    error           `json:"error,omitempty"`
}

func (r customHostGroupResponse) Error() error { return r.Err }

type customDeleteGroupResponse struct {
	Err error `json:"error,omitempty"`
}

func (r customDeleteGroupResponse) Error() error { return r.Err }

func customListGroupsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customGroupsResponse{Err: err}, nil
	}
	groups, err := customGroupsList(ctx)
	if err != nil {
		return customGroupsResponse{Err: err}, nil
	}
	return customGroupsResponse{Groups: groups}, nil
}

func customGroupAssignmentsEndpoint(ctx context.Context, _ interface{}, _ fleet.Service) (fleet.Errorer, error) {
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customGroupAssignmentsResponse{Err: err}, nil
	}
	db := customGroups.db
	var hostRows []struct {
		HostID  uint `db:"host_id"`
		GroupID uint `db:"group_id"`
	}
	if err := sqlx.SelectContext(ctx, db, &hostRows, `SELECT host_id, group_id FROM custom_group_hosts`); err != nil {
		return customGroupAssignmentsResponse{Err: ctxerr.Wrap(ctx, err, "select group hosts")}, nil
	}
	var policyRows []struct {
		PolicyID uint `db:"policy_id"`
		GroupID  uint `db:"group_id"`
	}
	if err := sqlx.SelectContext(ctx, db, &policyRows, `SELECT policy_id, group_id FROM custom_group_policies ORDER BY policy_id, group_id`); err != nil {
		return customGroupAssignmentsResponse{Err: ctxerr.Wrap(ctx, err, "select group policies")}, nil
	}
	resp := customGroupAssignmentsResponse{
		HostGroups:   make(map[uint]uint, len(hostRows)),
		PolicyGroups: make(map[uint][]uint),
	}
	for _, r := range hostRows {
		resp.HostGroups[r.HostID] = r.GroupID
	}
	for _, r := range policyRows {
		resp.PolicyGroups[r.PolicyID] = append(resp.PolicyGroups[r.PolicyID], r.GroupID)
	}
	return resp, nil
}

func customGetGroupEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customGroupRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	detail, err := customGroupsDetail(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

func customCreateGroupEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customCreateGroupRequest)
	// Groups decide which policies apply, so managing them needs the right to manage policies.
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	name, description, err := customValidateGroup(req.Name, req.Description)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	res, err := customGroups.db.ExecContext(ctx, `INSERT INTO custom_groups (name, description) VALUES (?, ?)`, name, description)
	if err != nil {
		return customGroupResponse{Err: customGroupsNameError(ctx, err, name)}, nil
	}
	id, _ := res.LastInsertId()
	customGroupsLog(ctx, "group created", "group_id", id, "name", name)
	customLog(ctx, svc, customLogGroupCreated, customLogDetails{"group_id": id, "group_name": name})
	detail, err := customGroupsDetail(ctx, uint(id)) //nolint:gosec // auto-increment id, never negative
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

func customModifyGroupEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customModifyGroupRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	current, err := customGroupsGet(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	name, description := current.Name, current.Description
	if req.Name != nil {
		name = *req.Name
	}
	if req.Description != nil {
		description = *req.Description
	}
	if name, description, err = customValidateGroup(name, description); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	if _, err := customGroups.db.ExecContext(ctx, `UPDATE custom_groups SET name = ?, description = ? WHERE id = ?`, name, description, req.ID); err != nil {
		return customGroupResponse{Err: customGroupsNameError(ctx, err, name)}, nil
	}
	customGroupsLog(ctx, "group changed", "group_id", req.ID, "name", name)
	if name != current.Name || description != current.Description {
		customLog(ctx, svc, customLogGroupEdited, customLogDetails{"group_id": req.ID, "group_name": name, "old_name": current.Name})
	}
	detail, err := customGroupsDetail(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

func customDeleteGroupEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customGroupRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customDeleteGroupResponse{Err: err}, nil
	}
	group, err := customGroupsGet(ctx, req.ID)
	if err != nil {
		return customDeleteGroupResponse{Err: err}, nil
	}
	// A policy whose last group disappears would start applying to every host. Make that
	// an explicit step: the policies have to be taken out of the group first.
	if group.PolicyCount > 0 {
		return customDeleteGroupResponse{Err: &fleet.ConflictError{
			Message: fmt.Sprintf("%q still has %d policies. Remove them from the group first.", group.Name, group.PolicyCount),
		}}, nil
	}
	// An app offered to this group alone would be offered to nobody, which nothing on the
	// app's page could say: there, no group picked means every device.
	apps, err := customAppsOnlyForGroup(ctx, req.ID)
	if err != nil {
		return customDeleteGroupResponse{Err: err}, nil
	}
	if len(apps) > 0 {
		return customDeleteGroupResponse{Err: &fleet.ConflictError{
			Message: fmt.Sprintf("%q is the only group these apps are offered to: %s. Change that in the App catalog first.", group.Name, strings.Join(apps, ", ")),
		}}, nil
	}
	err = common_mysql.WithTxx(ctx, customGroups.db, func(tx sqlx.ExtContext) error {
		for _, stmt := range []string{
			`DELETE FROM custom_group_hosts WHERE group_id = ?`,
			`DELETE FROM custom_group_policies WHERE group_id = ?`,
			`DELETE FROM custom_group_enroll_secrets WHERE group_id = ?`,
			`DELETE FROM custom_groups WHERE id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, stmt, req.ID); err != nil {
				return err
			}
		}
		return nil
	}, customGroups.logger)
	if err != nil {
		return customDeleteGroupResponse{Err: ctxerr.Wrap(ctx, err, "delete custom group")}, nil
	}
	customGroupsLog(ctx, "group deleted", "group_id", req.ID, "name", group.Name)
	customLog(ctx, svc, customLogGroupDeleted, customLogDetails{"group_id": req.ID, "group_name": group.Name})
	return customDeleteGroupResponse{}, nil
}

func customSetGroupPoliciesEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetGroupPoliciesRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	group, err := customGroupsGet(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	wanted := slices.Compact(slices.Sorted(slices.Values(req.PolicyIDs)))
	if len(wanted) > 0 {
		policies, err := customGroups.ds.PoliciesByID(ctx, wanted)
		if err != nil && !fleet.IsNotFound(err) {
			return customGroupResponse{Err: ctxerr.Wrap(ctx, err, "get policies")}, nil
		}
		for _, id := range wanted {
			if p, ok := policies[id]; !ok || p == nil {
				return customGroupResponse{Err: fleet.NewInvalidArgumentError("policy_ids", fmt.Sprintf("policy %d does not exist", id))}, nil
			} else if p.TeamID != nil {
				return customGroupResponse{Err: fleet.NewInvalidArgumentError("policy_ids", fmt.Sprintf("policy %d belongs to a fleet", id))}, nil
			}
		}
	}

	var before []uint
	if err := sqlx.SelectContext(ctx, customGroups.db, &before, `SELECT policy_id FROM custom_group_policies WHERE group_id = ?`, req.ID); err != nil {
		return customGroupResponse{Err: ctxerr.Wrap(ctx, err, "select group policies")}, nil
	}
	err = common_mysql.WithTxx(ctx, customGroups.db, func(tx sqlx.ExtContext) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM custom_group_policies WHERE group_id = ?`, req.ID); err != nil {
			return err
		}
		for _, policyID := range wanted {
			if _, err := tx.ExecContext(ctx, `INSERT INTO custom_group_policies (policy_id, group_id) VALUES (?, ?)`, policyID, req.ID); err != nil {
				return err
			}
		}
		return nil
	}, customGroups.logger)
	if err != nil {
		return customGroupResponse{Err: ctxerr.Wrap(ctx, err, "save group policies")}, nil
	}
	customGroupsLog(ctx, "group policies changed", "group_id", req.ID, "policy_ids", fmt.Sprint(wanted))

	if !slices.Equal(slices.Sorted(slices.Values(before)), wanted) {
		customGroupsMarkChanged(ctx)
		without := func(ids, others []uint) []uint {
			return slices.DeleteFunc(slices.Clone(ids), func(id uint) bool { return slices.Contains(others, id) })
		}
		customLog(ctx, svc, customLogGroupPolicies, customLogDetails{
			"group_id": group.ID, "group_name": group.Name,
			"added":   customLogPolicyNames(ctx, customGroups.db, without(wanted, before)),
			"removed": customLogPolicyNames(ctx, customGroups.db, without(before, wanted)),
		})
	}

	detail, err := customGroupsDetail(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

// customSetPolicyGroupsEndpoint sets everything a policy is for in one step. Going group by
// group would leave the policy with no group in between, and so apply it to every device.
func customSetPolicyGroupsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetPolicyGroupsRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Policy{}, fleet.ActionWrite); err != nil {
		return customPolicyGroupsResponse{Err: err}, nil
	}
	policies, err := customGroups.ds.PoliciesByID(ctx, []uint{req.ID})
	if err != nil {
		return customPolicyGroupsResponse{Err: ctxerr.Wrap(ctx, err, "get policy")}, nil
	}
	policy := policies[req.ID]
	if policy == nil || policy.TeamID != nil {
		return customPolicyGroupsResponse{Err: fleet.NewInvalidArgumentError("id", "this policy belongs to a fleet or does not exist")}, nil
	}
	groups, err := customGroupsList(ctx)
	if err != nil {
		return customPolicyGroupsResponse{Err: err}, nil
	}
	wanted := slices.Compact(slices.Sorted(slices.Values(req.GroupIDs)))
	names := make([]string, 0, len(wanted)) // for the log entry
	if slices.Contains(wanted, customNoGroupID) {
		names = append(names, customNoGroupName)
	}
	for _, g := range groups {
		if slices.Contains(wanted, g.ID) {
			names = append(names, g.Name)
		}
	}
	if len(names) != len(wanted) {
		return customPolicyGroupsResponse{Err: fleet.NewInvalidArgumentError("group_ids", "one of the groups no longer exists")}, nil
	}

	var before []uint
	err = common_mysql.WithTxx(ctx, customGroups.db, func(tx sqlx.ExtContext) error {
		if err := sqlx.SelectContext(ctx, tx, &before, `SELECT group_id FROM custom_group_policies WHERE policy_id = ?`, req.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM custom_group_policies WHERE policy_id = ?`, req.ID); err != nil {
			return err
		}
		for _, groupID := range wanted {
			if _, err := tx.ExecContext(ctx, `INSERT INTO custom_group_policies (policy_id, group_id) VALUES (?, ?)`, req.ID, groupID); err != nil {
				return err
			}
		}
		return nil
	}, customGroups.logger)
	if err != nil {
		return customPolicyGroupsResponse{Err: ctxerr.Wrap(ctx, err, "save the policy's groups")}, nil
	}
	if !slices.Equal(slices.Sorted(slices.Values(before)), wanted) {
		customGroupsLog(ctx, "policy's groups changed", "policy_id", req.ID, "group_ids", fmt.Sprint(wanted))
		customGroupsMarkChanged(ctx)
		customLog(ctx, svc, customLogPolicyGroups, customLogDetails{"policy_id": policy.ID, "policy_name": policy.Name, "groups": names})
	}
	return customPolicyGroupsResponse{PolicyID: req.ID, GroupIDs: append([]uint{}, wanted...)}, nil
}

func customAddGroupHostsEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAddGroupHostsRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customGroupResponse{Err: err}, nil
	}
	group, err := customGroupsGet(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	hostIDs := slices.Compact(slices.Sorted(slices.Values(req.HostIDs)))
	switch {
	case len(hostIDs) == 0:
		return customGroupResponse{Err: fleet.NewInvalidArgumentError("host_ids", "cannot be empty")}, nil
	case len(hostIDs) > customGroupMaxHostsPerCall:
		return customGroupResponse{Err: fleet.NewInvalidArgumentError("host_ids", fmt.Sprintf("at most %d hosts per request", customGroupMaxHostsPerCall))}, nil
	}
	// Check every host before changing any, so a refused host doesn't leave half the work done.
	hosts := make([]*fleet.Host, 0, len(hostIDs))
	for _, hostID := range hostIDs {
		host, err := customGroupsWritableHost(ctx, hostID)
		if err != nil {
			return customGroupResponse{Err: err}, nil
		}
		hosts = append(hosts, host)
	}
	var already []uint // only for the log entry
	if err := sqlx.SelectContext(ctx, customGroups.db, &already, `SELECT host_id FROM custom_group_hosts WHERE group_id = ?`, req.ID); err != nil {
		customGroupsLogError(ctx, "look up the devices of a group", err, "group_id", req.ID)
	}
	for _, host := range hosts {
		if err := customGroupsSetHostGroup(ctx, host.ID, &req.ID); err != nil {
			return customGroupResponse{Err: err}, nil
		}
	}
	customGroupsLog(ctx, "hosts added to group", "group_id", req.ID, "host_ids", fmt.Sprint(hostIDs))
	var movedIDs []uint
	var names []string
	for _, host := range hosts {
		if !slices.Contains(already, host.ID) {
			movedIDs, names = append(movedIDs, host.ID), append(names, customLogHostName(ctx, host))
		}
	}
	if len(movedIDs) > 0 {
		customLog(ctx, svc, customLogGroupJoined, customLogDetails{"group_id": group.ID, "group_name": group.Name, "host_ids": movedIDs, "host_names": names})
	}
	customGroupsMarkChanged(ctx)
	for _, host := range hosts {
		customGroupsRequestRefetch(ctx, host.ID)
	}

	detail, err := customGroupsDetail(ctx, req.ID)
	if err != nil {
		return customGroupResponse{Err: err}, nil
	}
	return customGroupResponse{Group: detail}, nil
}

func customGetHostGroupEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customGroupRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	host, err := customGroups.ds.HostLite(ctx, req.ID)
	if err != nil {
		return customHostGroupResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := customGroups.authz.Authorize(ctx, host, fleet.ActionRead); err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	group, err := customGroupsOfHost(ctx, host.ID)
	if err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	return customHostGroupResponse{HostID: host.ID, Group: group}, nil
}

func customSetHostGroupEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetHostGroupRequest)
	if err := customGroupsAuthorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	host, err := customGroupsWritableHost(ctx, req.ID)
	if err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	groupID := req.GroupID
	if groupID != nil && *groupID == 0 {
		groupID = nil
	}
	if groupID != nil {
		if _, err := customGroupsGet(ctx, *groupID); err != nil {
			if fleet.IsNotFound(err) {
				err = fleet.NewInvalidArgumentError("group_id", "this group does not exist")
			}
			return customHostGroupResponse{Err: err}, nil
		}
	}
	before, err := customGroupsOfHost(ctx, host.ID)
	if err != nil {
		customGroupsLogError(ctx, "look up the group a device leaves", err, "host_id", host.ID) // only for the log entry
	}
	if err := customGroupsSetHostGroup(ctx, host.ID, groupID); err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	customGroupsLog(ctx, "host group changed", "host_id", host.ID, "group_id", ptr.ValOrZero(groupID))
	customGroupsMarkChanged(ctx)
	customGroupsRequestRefetch(ctx, host.ID)

	group, err := customGroupsOfHost(ctx, host.ID)
	if err != nil {
		return customHostGroupResponse{Err: err}, nil
	}
	switch {
	case group != nil && before != nil && group.ID == before.ID: // it was there already
	case group != nil:
		customLogHost(ctx, svc, customLogGroupJoined, host, customLogDetails{"group_id": group.ID, "group_name": group.Name})
	case before != nil:
		customLogHost(ctx, svc, customLogGroupLeft, host, customLogDetails{"group_id": before.ID, "group_name": before.Name})
	}
	return customHostGroupResponse{HostID: host.ID, Group: group}, nil
}

////////////////////////////////////////////////////////////////////////////////
// Authorization and validation
////////////////////////////////////////////////////////////////////////////////

// customGroupsAuthorize is the first check of every endpoint. It also makes sure the
// feature is running before anything touches the tables.
func customGroupsAuthorize(ctx context.Context, object any, action string) error {
	az := customGroups.authz
	if az == nil || customGroups.db == nil || customGroups.ds == nil || !fleet.CustomGroupsReady.Load() {
		return ctxerr.New(ctx, "custom groups feature is not initialized")
	}
	return az.Authorize(ctx, object, action)
}

// customGroupsWritableHost loads a host and checks that the user may change it. The
// caller has already passed the generic check.
func customGroupsWritableHost(ctx context.Context, hostID uint) (*fleet.Host, error) {
	host, err := customGroups.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := customGroups.authz.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return nil, err
	}
	return host, nil
}

// customValidateGroup returns the trimmed name and description, or an error if they can't be stored.
func customValidateGroup(name, description string) (string, string, error) {
	name, description = strings.TrimSpace(name), strings.TrimSpace(description)
	switch {
	case name == "":
		return "", "", fleet.NewInvalidArgumentError("name", "cannot be empty")
	case utf8.RuneCountInString(name) > customGroupNameMaxLen:
		return "", "", fleet.NewInvalidArgumentError("name", fmt.Sprintf("must be %d characters or fewer", customGroupNameMaxLen))
	case strings.ContainsFunc(name, unicode.IsControl):
		return "", "", fleet.NewInvalidArgumentError("name", "cannot contain control characters")
	case utf8.RuneCountInString(description) > customGroupDescriptionMaxLen:
		return "", "", fleet.NewInvalidArgumentError("description", fmt.Sprintf("must be %d characters or fewer", customGroupDescriptionMaxLen))
	case strings.ContainsFunc(description, unicode.IsControl):
		return "", "", fleet.NewInvalidArgumentError("description", "cannot contain control characters")
	}
	return name, description, nil
}

// customGroupsNameError turns the unique-name violation into a readable conflict.
func customGroupsNameError(ctx context.Context, err error, name string) error {
	var mysqlErr *mysql_driver.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
		return &fleet.ConflictError{Message: fmt.Sprintf("A group named %q already exists.", name)}
	}
	return ctxerr.Wrap(ctx, err, "save custom group")
}

func customGroupsLog(ctx context.Context, msg string, keyvals ...any) {
	logger := customGroups.logger
	if logger == nil {
		return
	}
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		keyvals = append(keyvals, "user_id", vc.User.ID, "user_email", vc.User.Email)
	}
	logger.InfoContext(ctx, "custom groups: "+msg, keyvals...)
}

////////////////////////////////////////////////////////////////////////////////
// Keeping stored policy results in line with the groups
////////////////////////////////////////////////////////////////////////////////

// Which policies a host runs and shows follows the groups at once (the datastore hooks).
// Results a host has already stored are a different matter: when a policy stops applying
// to a host, its old pass or fail would keep counting on the Policies page and in the
// host's failing-policies count. Fleet removes such results itself the next time the host
// reports, but an offline host may not report for weeks, so we remove them too. Not right
// away, though: only once the assignments have been left alone for customGroupsSettleTime.

// customGroupsMarkChanged records that hosts or policies moved between groups.
func customGroupsMarkChanged(ctx context.Context) {
	_, err := customGroups.db.ExecContext(ctx, `
INSERT INTO custom_group_state (id, version, changed_at) VALUES (1, 1, NOW(6))
ON DUPLICATE KEY UPDATE version = version + 1, changed_at = NOW(6)`)
	if err != nil {
		// Without the mark our clean-up doesn't run; Fleet's own, at each host's next report, still does.
		customGroupsLogError(ctx, "record group change", err)
	}
}

// customGroupsRequestRefetch makes a host run its new set of policies at its next check-in
// instead of at its next scheduled policy run.
func customGroupsRequestRefetch(ctx context.Context, hostID uint) {
	if err := customGroups.ds.UpdateHostRefetchRequested(ctx, hostID, true); err != nil {
		customGroupsLogError(ctx, "request host refetch", err, "host_id", hostID)
	}
}

// customGroupsSweepIfSettled removes out-of-scope results if assignments changed since the
// last clean-up and have not changed for at least settle. It reports whether it ran.
func customGroupsSweepIfSettled(ctx context.Context, settle time.Duration) (bool, error) {
	var state struct {
		Version      uint64 `db:"version"`
		SweptVersion uint64 `db:"swept_version"`
		AgeSeconds   int64  `db:"age_seconds"`
	}
	err := sqlx.GetContext(ctx, customGroups.db, &state, `
SELECT version, swept_version, TIMESTAMPDIFF(SECOND, changed_at, NOW(6)) AS age_seconds
FROM custom_group_state WHERE id = 1`)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil // nothing was ever assigned
	case err != nil:
		return false, ctxerr.Wrap(ctx, err, "select custom group state")
	}
	if state.SweptVersion >= state.Version || time.Duration(state.AgeSeconds)*time.Second < settle {
		return false, nil
	}
	if err := customGroupsSweep(ctx); err != nil {
		return false, err
	}
	// Only up to the version this run started from: a change made meanwhile stays pending.
	_, err = customGroups.db.ExecContext(ctx,
		`UPDATE custom_group_state SET swept_version = GREATEST(swept_version, ?) WHERE id = 1`, state.Version)
	return true, ctxerr.Wrap(ctx, err, "update custom group state")
}

// customGroupsSweep removes every stored result of a policy for a host it does not apply to.
func customGroupsSweep(ctx context.Context) error {
	for range 100 { // far more batches than any real fleet needs; guards against looping forever
		var rows []struct {
			HostID   uint `db:"host_id"`
			PolicyID uint `db:"policy_id"`
		}
		// policy_membership is Fleet's table; it is only read here.
		err := sqlx.SelectContext(ctx, customGroups.db, &rows, `
SELECT pm.host_id, pm.policy_id
FROM policy_membership pm
WHERE NOT `+customGroupsPolicyAppliesSQL("pm.policy_id", "pm.host_id")+`
ORDER BY pm.host_id
LIMIT ?`, customGroupsSweepBatch)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "select out-of-scope policy results")
		}
		byHost := make(map[uint][]uint)
		for _, r := range rows {
			byHost[r.HostID] = append(byHost[r.HostID], r.PolicyID)
		}
		for hostID, policyIDs := range byHost {
			if err := customGroupsClearHostPolicies(ctx, hostID, policyIDs); err != nil {
				return err
			}
		}
		if len(rows) < customGroupsSweepBatch {
			return nil
		}
	}
	return nil
}

// customGroupsClearHostPolicies deletes stored results through Fleet's own datastore
// methods, the ones its policy reporting uses for results that fell out of scope.
func customGroupsClearHostPolicies(ctx context.Context, hostID uint, policyIDs []uint) error {
	ds := customGroups.ds
	if err := ds.ClearHostPolicyMembershipForPolicies(ctx, hostID, policyIDs); err != nil {
		return ctxerr.Wrap(ctx, err, "clear stored policy results")
	}
	if err := ds.UpdateHostIssuesFailingPoliciesForSingleHost(ctx, hostID); err != nil {
		customGroupsLogError(ctx, "update failing policies count", err, "host_id", hostID)
	}
	return nil
}

func customGroupsLogError(ctx context.Context, msg string, err error, keyvals ...any) {
	if logger := customGroups.logger; logger != nil {
		logger.ErrorContext(ctx, "custom groups: "+msg, append(keyvals, "err", err)...)
	}
}

////////////////////////////////////////////////////////////////////////////////
// Storage. Our tables, plus read-only joins to Fleet's hosts, policies and
// enroll_secrets tables so that what was deleted in Fleet is not counted or listed.
////////////////////////////////////////////////////////////////////////////////

const customGroupsSelect = `
SELECT g.id, g.name, g.description,
  (SELECT COUNT(*) FROM custom_group_hosts gh JOIN hosts h ON h.id = gh.host_id WHERE gh.group_id = g.id) AS host_count,
  (SELECT COUNT(*) FROM custom_group_policies gp JOIN policies p ON p.id = gp.policy_id WHERE gp.group_id = g.id) AS policy_count,
  EXISTS (SELECT 1 FROM custom_group_enroll_secrets ges JOIN enroll_secrets es
    ON es.team_id IS NULL AND SHA2(es.secret, 256) = ges.secret_sha256 WHERE ges.group_id = g.id) AS has_enroll_secret
FROM custom_groups g`

func customGroupsList(ctx context.Context) ([]customGroup, error) {
	groups := []customGroup{}
	if err := sqlx.SelectContext(ctx, customGroups.db, &groups, customGroupsSelect+` ORDER BY g.name`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select custom groups")
	}
	return groups, nil
}

func customGroupsGet(ctx context.Context, id uint) (*customGroup, error) {
	var group customGroup
	err := sqlx.GetContext(ctx, customGroups.db, &group, customGroupsSelect+` WHERE g.id = ?`, id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, customGroupNotFound{}
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select custom group")
	}
	return &group, nil
}

func customGroupsDetail(ctx context.Context, id uint) (*customGroupDetail, error) {
	group, err := customGroupsGet(ctx, id)
	if err != nil {
		return nil, err
	}
	detail := &customGroupDetail{customGroup: *group, PolicyIDs: []uint{}, Hosts: []customGroupHost{}}
	err = sqlx.SelectContext(ctx, customGroups.db, &detail.PolicyIDs, `
SELECT gp.policy_id FROM custom_group_policies gp JOIN policies p ON p.id = gp.policy_id
WHERE gp.group_id = ? ORDER BY gp.policy_id`, id)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select group policies")
	}

	// The display name set by IT, if that feature's table is there.
	customName, join := `''`, ``
	if fleet.CustomHostNamesReady.Load() {
		customName, join = `COALESCE(chn.name, '')`, ` LEFT JOIN custom_host_names chn ON chn.host_id = h.id`
	}
	err = sqlx.SelectContext(ctx, customGroups.db, &detail.Hosts, `
SELECT h.id, h.hostname, h.computer_name, h.platform, h.hardware_serial, h.hardware_model, `+customName+` AS custom_name
FROM custom_group_hosts gh JOIN hosts h ON h.id = gh.host_id`+join+`
WHERE gh.group_id = ? ORDER BY h.id`, id)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select group hosts")
	}
	for i := range detail.Hosts {
		h := &detail.Hosts[i]
		if h.DisplayName = h.CustomName; h.DisplayName == "" {
			h.DisplayName = fleet.HostDisplayName(h.ComputerName, h.Hostname, h.HardwareModel, h.HardwareSerial)
		}
	}
	slices.SortStableFunc(detail.Hosts, func(a, b customGroupHost) int {
		return strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName))
	})
	return detail, nil
}

func customGroupsOfHost(ctx context.Context, hostID uint) (*customGroupRef, error) {
	var ref customGroupRef
	err := sqlx.GetContext(ctx, customGroups.db, &ref, `
SELECT g.id, g.name FROM custom_group_hosts gh JOIN custom_groups g ON g.id = gh.group_id WHERE gh.host_id = ?`, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, ctxerr.Wrap(ctx, err, "select host group")
	}
	return &ref, nil
}

// customGroupsSetHostGroup puts the host in the group, or takes it out of its group when groupID is nil.
func customGroupsSetHostGroup(ctx context.Context, hostID uint, groupID *uint) error {
	var err error
	if groupID == nil {
		_, err = customGroups.db.ExecContext(ctx, `DELETE FROM custom_group_hosts WHERE host_id = ?`, hostID)
	} else {
		_, err = customGroups.db.ExecContext(ctx,
			`INSERT INTO custom_group_hosts (host_id, group_id) VALUES (?, ?) ON DUPLICATE KEY UPDATE group_id = VALUES(group_id)`,
			hostID, *groupID)
	}
	return ctxerr.Wrap(ctx, err, "save host group")
}
