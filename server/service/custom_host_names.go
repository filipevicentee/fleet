package service

// CUSTOM: hostnames. Custom host display names; every host has one. It starts as the
// host's own name and can then only be edited by IT. All code for this feature lives
// in this file; hooks into upstream files are listed in CUSTOM.md.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fleetdm/fleet/v4/server"
	activity_api "github.com/fleetdm/fleet/v4/server/activity/api"
	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
	"github.com/jmoiron/sqlx"
)

const (
	customHostNameMaxLen        = 255
	customHostNameBackfillBatch = 500
	customHostNameBackfillEvery = time.Minute
)

// customHostNameStore is the storage behind the feature; tests swap in a fake.
type customHostNameStore interface {
	ensureTable(ctx context.Context) error
	get(ctx context.Context, hostID uint) (name string, ok bool, err error)
	all(ctx context.Context) (map[uint]string, error)
	set(ctx context.Context, hostID uint, name string) error
	// backfill stores the current name of up to limit hosts that don't have a display
	// name yet, and returns how many it stored.
	backfill(ctx context.Context, limit int) (int, error)
}

// customHostNames holds the feature's dependencies. The handler receives fleet.Service
// wrapped by NewMetricsService, so *Service fields (ds, authz) aren't reachable from
// endpoints and are captured here at startup instead. A nil store disables the overlay.
var customHostNames struct {
	store  customHostNameStore
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
}

// InitCustomHostNames is called once at startup by InitCustom. It creates the custom table and
// starts the background job that gives new hosts their initial display name.
func InitCustomHostNames(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom host names: create authorizer, feature disabled", "err", err)
		return
	}
	// The primary is used for reads too, so a name is visible right after it's saved.
	store := &customHostNameDB{db: dbConns.Primary}
	customHostNames.store = store
	customHostNames.ds = ds
	customHostNames.authz = authorizer
	customHostNames.logger = logger

	tableReady := true
	if err := store.ensureTable(ctx); err != nil {
		// Retried by the background loop; until then the overlay falls back to original names.
		logger.ErrorContext(ctx, "custom host names: create table", "err", err)
		tableReady = false
	}
	// Host search SQL may reference the table from now on (see datastore/mysql/custom_host_names.go).
	fleet.CustomHostNamesReady.Store(tableReady)
	activity_api.CustomActivityOverlay = customOverlayActivityNames
	go customHostNamesBackfillLoop(ctx, store, tableReady, logger)
}

func customHostNamesBackfillLoop(ctx context.Context, store customHostNameStore, tableReady bool, logger *slog.Logger) {
	ticker := time.NewTicker(customHostNameBackfillEvery)
	defer ticker.Stop()
	for {
		if !tableReady {
			if err := store.ensureTable(ctx); err != nil {
				logger.ErrorContext(ctx, "custom host names: create table", "err", err)
			} else {
				tableReady = true
				fleet.CustomHostNamesReady.Store(true)
			}
		}
		if tableReady {
			if err := customHostNamesBackfill(ctx, store); err != nil {
				logger.ErrorContext(ctx, "custom host names: backfill", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func customHostNamesBackfill(ctx context.Context, store customHostNameStore) error {
	for {
		n, err := store.backfill(ctx, customHostNameBackfillBatch)
		if err != nil {
			return err
		}
		if n < customHostNameBackfillBatch {
			return nil
		}
	}
}

func customHostNamesLog(ctx context.Context, msg string, err error) {
	if l := customHostNames.logger; l != nil {
		l.ErrorContext(ctx, msg, "err", err)
	}
}

// customValidateHostName returns the trimmed name, or an error if it can't be stored.
func customValidateHostName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", fleet.NewInvalidArgumentError("name", "cannot be empty")
	case utf8.RuneCountInString(name) > customHostNameMaxLen:
		return "", fleet.NewInvalidArgumentError("name", "must be 255 characters or fewer")
	case strings.ContainsFunc(name, unicode.IsControl):
		return "", fleet.NewInvalidArgumentError("name", "cannot contain control characters")
	}
	return name, nil
}

////////////////////////////////////////////////////////////////////////////////
// Overlay of Fleet's display_name. Lookup failures fall back to the original name
// so a problem in our table never breaks Fleet's host pages.
////////////////////////////////////////////////////////////////////////////////

// customApplyHostDetailName is hooked into hostDetailResponseForHost (host details and
// the end-user "My device" page). Accounts that just got another username go the same way.
func customApplyHostDetailName(ctx context.Context, resp *fleet.HostDetailResponse) *fleet.HostDetailResponse {
	if resp != nil && resp.Host.Platform == "windows" {
		customShowRenamedAccounts(ctx, resp.ID, resp.DetailUpdatedAt, resp.Users)
	}
	store := customHostNames.store
	if store == nil || resp == nil {
		return resp
	}
	name, ok, err := store.get(ctx, resp.ID)
	if err != nil {
		customHostNamesLog(ctx, "custom host names: overlay host details", err)
		return resp
	}
	if ok {
		resp.DisplayName = name
	}
	return resp
}

// customOverlayHostNames is hooked into listHostsEndpoint, which streams hosts. The whole
// table is loaded once per request: one query regardless of page size, and the table has
// at most one small row per host.
func customOverlayHostNames(ctx context.Context, hosts iter.Seq2[*fleet.HostResponse, error]) iter.Seq2[*fleet.HostResponse, error] {
	store := customHostNames.store
	if store == nil {
		return hosts
	}
	return func(yield func(*fleet.HostResponse, error) bool) {
		names, err := store.all(ctx)
		if err != nil {
			customHostNamesLog(ctx, "custom host names: overlay host list", err)
		}
		for h, err := range hosts {
			if err == nil && h != nil && h.Host != nil {
				if name, ok := names[h.ID]; ok {
					h.DisplayName = name
				}
			}
			if !yield(h, err) {
				return
			}
		}
	}
}

// customApplyHostNames is hooked into listHostsInLabelEndpoint (hosts table filtered by label).
func customApplyHostNames(ctx context.Context, hosts []fleet.HostResponse) []fleet.HostResponse {
	store := customHostNames.store
	if store == nil || len(hosts) == 0 {
		return hosts
	}
	names, err := store.all(ctx)
	if err != nil {
		customHostNamesLog(ctx, "custom host names: overlay label host list", err)
		return hosts
	}
	for i := range hosts {
		if hosts[i].Host == nil {
			continue
		}
		if name, ok := names[hosts[i].ID]; ok {
			hosts[i].DisplayName = name
		}
	}
	return hosts
}

// customOverlayActivityNames is registered as activity_api.CustomActivityOverlay, which
// is hooked into the activity list endpoints (the dashboard feed and the host page).
// Activities store the host's name as it was when they happened; this shows the host's
// current custom display name instead. Stored activities are not changed.
func customOverlayActivityNames(ctx context.Context, activities []*activity_api.Activity) {
	store := customHostNames.store
	if store == nil {
		return
	}
	var names map[uint]string // loaded only if an activity mentions a host
	for _, a := range activities {
		if a == nil || a.Details == nil || !bytes.Contains(*a.Details, []byte(`"host_display_name`)) {
			continue
		}
		if names == nil {
			loaded, err := store.all(ctx)
			if err != nil {
				customHostNamesLog(ctx, "custom host names: overlay activities", err)
				return
			}
			if names = loaded; names == nil {
				names = map[uint]string{}
			}
		}
		if updated, ok := customRewriteActivityDetails(*a.Details, names); ok {
			a.Details = &updated
		}
	}
}

// customRewriteActivityDetails replaces host_display_name (matched by host_id) and
// host_display_names (matched by host_ids) in an activity's details. It reports false
// when nothing changed.
func customRewriteActivityDetails(details json.RawMessage, names map[uint]string) (json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(details, &fields); err != nil {
		return nil, false
	}
	changed := false

	var id uint
	if _, has := fields["host_display_name"]; has && json.Unmarshal(fields["host_id"], &id) == nil {
		if name, ok := names[id]; ok {
			if encoded, err := json.Marshal(name); err == nil {
				fields["host_display_name"] = encoded
				changed = true
			}
		}
	}

	var ids []uint
	var displayNames []string
	if json.Unmarshal(fields["host_ids"], &ids) == nil && json.Unmarshal(fields["host_display_names"], &displayNames) == nil &&
		len(ids) > 0 && len(ids) == len(displayNames) {
		for i, hostID := range ids {
			if name, ok := names[hostID]; ok {
				displayNames[i] = name
				changed = true
			}
		}
		if encoded, err := json.Marshal(displayNames); err == nil {
			fields["host_display_names"] = encoded
		}
	}

	if !changed {
		return nil, false
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return nil, false
	}
	return out, true
}

////////////////////////////////////////////////////////////////////////////////
// Endpoints
////////////////////////////////////////////////////////////////////////////////

// attachCustomHostNameRoutes is called by attachCustomRoutes (custom.go).
func attachCustomHostNameRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.GET("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/name", customGetHostNameEndpoint, customGetHostNameRequest{})
	ue.PUT("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/name", customSetHostNameEndpoint, customSetHostNameRequest{})
}

type customGetHostNameRequest struct {
	ID uint `url:"id"`
}

type customSetHostNameRequest struct {
	ID   uint   `url:"id"`
	Name string `json:"name"`
}

type customHostNameResponse struct {
	HostID uint `json:"host_id"`
	// DisplayName is the name shown in Fleet.
	DisplayName string `json:"display_name"`
	// OriginalName is the name the host reports (computer name or hostname); never changed by us.
	OriginalName string `json:"original_name"`
	Err          error  `json:"error,omitempty"`
}

func (r customHostNameResponse) Error() error { return r.Err }

func customGetHostNameEndpoint(ctx context.Context, request interface{}, _ fleet.Service) (fleet.Errorer, error) {
	req := request.(*customGetHostNameRequest)
	host, err := customAuthorizeHost(ctx, req.ID, fleet.ActionRead)
	if err != nil {
		return customHostNameResponse{Err: err}, nil
	}
	resp := customHostNameResponse{HostID: host.ID, DisplayName: host.DisplayName(), OriginalName: host.DisplayName()}
	name, ok, err := customHostNames.store.get(ctx, host.ID)
	if err != nil {
		return customHostNameResponse{Err: ctxerr.Wrap(ctx, err, "get custom host name")}, nil
	}
	if ok {
		resp.DisplayName = name
	}
	return resp, nil
}

func customSetHostNameEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customSetHostNameRequest)
	host, err := customAuthorizeHost(ctx, req.ID, fleet.ActionWrite)
	if err != nil {
		return customHostNameResponse{Err: err}, nil
	}
	name, err := customValidateHostName(req.Name)
	if err != nil {
		return customHostNameResponse{Err: err}, nil
	}
	old := customLogHostName(ctx, host)
	if err := customHostNames.store.set(ctx, host.ID, name); err != nil {
		return customHostNameResponse{Err: ctxerr.Wrap(ctx, err, "set custom host name")}, nil
	}
	if old != name {
		customLogHost(ctx, svc, customLogDeviceRenamed, host, customLogDetails{"old_name": old, "new_name": name})
	}
	return customHostNameResponse{HostID: host.ID, DisplayName: name, OriginalName: host.DisplayName()}, nil
}

// customAuthorizeHost follows Fleet's double-authorize pattern: generic check, load the
// host, then a check scoped to that host (and its team).
func customAuthorizeHost(ctx context.Context, hostID uint, action string) (*fleet.Host, error) {
	az := customHostNames.authz
	if az == nil || customHostNames.ds == nil || customHostNames.store == nil {
		return nil, ctxerr.New(ctx, "custom host names feature is not initialized")
	}
	if err := az.Authorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return nil, err
	}
	host, err := customHostNames.ds.HostLite(ctx, hostID)
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "get host")
	}
	if err := az.Authorize(ctx, host, action); err != nil {
		return nil, err
	}
	return host, nil
}

////////////////////////////////////////////////////////////////////////////////
// MySQL store. The table lives outside Fleet's migrations and has no foreign keys.
// Rows of deleted hosts are left behind on purpose: host IDs are never reused.
////////////////////////////////////////////////////////////////////////////////

type customHostNameDB struct {
	db *sqlx.DB
}

func (s *customHostNameDB) ensureTable(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS custom_host_names (
  host_id    INT UNSIGNED NOT NULL,
  name       VARCHAR(255) COLLATE utf8mb4_unicode_ci NOT NULL,
  updated_at TIMESTAMP(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
  PRIMARY KEY (host_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`)
	return ctxerr.Wrap(ctx, err, "create custom_host_names table")
}

func (s *customHostNameDB) get(ctx context.Context, hostID uint) (string, bool, error) {
	var name string
	err := sqlx.GetContext(ctx, s.db, &name, `SELECT name FROM custom_host_names WHERE host_id = ?`, hostID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, ctxerr.Wrap(ctx, err, "select custom host name")
	}
	return name, true, nil
}

func (s *customHostNameDB) all(ctx context.Context) (map[uint]string, error) {
	var rows []struct {
		HostID uint   `db:"host_id"`
		Name   string `db:"name"`
	}
	if err := sqlx.SelectContext(ctx, s.db, &rows, `SELECT host_id, name FROM custom_host_names`); err != nil {
		return nil, ctxerr.Wrap(ctx, err, "select custom host names")
	}
	names := make(map[uint]string, len(rows))
	for _, r := range rows {
		names[r.HostID] = r.Name
	}
	return names, nil
}

func (s *customHostNameDB) set(ctx context.Context, hostID uint, name string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO custom_host_names (host_id, name) VALUES (?, ?) ON DUPLICATE KEY UPDATE name = VALUES(name)`,
		hostID, name)
	return ctxerr.Wrap(ctx, err, "upsert custom host name")
}

// backfill reads Fleet's hosts table (read-only). Hosts are skipped until osquery has
// reported their details at least once, so the snapshot is the real computer name and
// not a placeholder from enrollment.
func (s *customHostNameDB) backfill(ctx context.Context, limit int) (int, error) {
	var hosts []struct {
		ID             uint   `db:"id"`
		ComputerName   string `db:"computer_name"`
		Hostname       string `db:"hostname"`
		HardwareModel  string `db:"hardware_model"`
		HardwareSerial string `db:"hardware_serial"`
	}
	err := sqlx.SelectContext(ctx, s.db, &hosts, `
SELECT h.id, h.computer_name, h.hostname, h.hardware_model, h.hardware_serial
FROM hosts h
LEFT JOIN custom_host_names c ON c.host_id = h.id
WHERE c.host_id IS NULL AND h.detail_updated_at > ?
ORDER BY h.id
LIMIT ?`, server.NeverTimestamp, limit)
	if err != nil {
		return 0, ctxerr.Wrap(ctx, err, "select hosts without custom name")
	}

	var placeholders []string
	var args []any
	for _, h := range hosts {
		name := strings.TrimSpace(fleet.HostDisplayName(h.ComputerName, h.Hostname, h.HardwareModel, h.HardwareSerial))
		if name == "" {
			continue
		}
		if utf8.RuneCountInString(name) > customHostNameMaxLen {
			name = string([]rune(name)[:customHostNameMaxLen])
		}
		placeholders = append(placeholders, "(?, ?)")
		args = append(args, h.ID, name)
	}
	if len(args) > 0 {
		// Never overwrite a row: an edit may have been saved since the SELECT.
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO custom_host_names (host_id, name) VALUES `+strings.Join(placeholders, ", ")+
				` ON DUPLICATE KEY UPDATE host_id = host_id`,
			args...)
		if err != nil {
			return 0, ctxerr.Wrap(ctx, err, "insert initial custom host names")
		}
	}
	// Report the number of hosts examined, so the caller keeps paging while full batches come back.
	return len(hosts), nil
}
