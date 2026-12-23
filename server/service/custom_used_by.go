package service

// CUSTOM: usedby. Removing the "Used by" email. Setting it goes through Fleet's own free
// endpoint (PUT /hosts/{id}/device_mapping), but Fleet has no call that takes a custom
// email away again, so this one endpoint does it, through Fleet's own datastore method.

import (
	"context"
	"log/slog"

	"github.com/fleetdm/fleet/v4/server/authz"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/contexts/viewer"
	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
)

// customUsedBy holds the feature's dependencies, captured at startup like customGroups.
var customUsedBy struct {
	ds     fleet.Datastore
	authz  *authz.Authorizer
	logger *slog.Logger
}

// InitCustomUsedBy is called once at startup by InitCustom.
func InitCustomUsedBy(ctx context.Context, ds fleet.Datastore, logger *slog.Logger) {
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		logger.ErrorContext(ctx, "custom used by: create authorizer, removing is disabled", "err", err)
		return
	}
	customUsedBy.ds = ds
	customUsedBy.authz = authorizer
	customUsedBy.logger = logger
}

func attachCustomUsedByRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	ue.DELETE("/api/_version_/fleet/custom/hosts/{id:[0-9]+}/used_by", customDeleteUsedByEndpoint, customUsedByRequest{})
}

type customUsedByRequest struct {
	ID uint `url:"id"`
}

// Same shape as Fleet's answer to setting the email.
type customUsedByResponse struct {
	HostID        uint                       `json:"host_id"`
	DeviceMapping []*fleet.HostDeviceMapping `json:"device_mapping"`
	Err           error                      `json:"error,omitempty"`
}

func (r customUsedByResponse) Error() error { return r.Err }

// customDeleteUsedByEndpoint asks for what Fleet asks to set the email: the right to
// change this host.
func customDeleteUsedByEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customUsedByRequest)
	ds, az := customUsedBy.ds, customUsedBy.authz
	if ds == nil || az == nil {
		return customUsedByResponse{Err: ctxerr.New(ctx, "custom used by feature is not initialized")}, nil
	}
	if err := az.Authorize(ctx, &fleet.Host{}, fleet.ActionList); err != nil {
		return customUsedByResponse{Err: err}, nil
	}
	host, err := ds.HostLite(ctx, req.ID)
	if err != nil {
		return customUsedByResponse{Err: ctxerr.Wrap(ctx, err, "get host")}, nil
	}
	if err := az.Authorize(ctx, host, fleet.ActionWrite); err != nil {
		return customUsedByResponse{Err: err}, nil
	}

	// Fleet shows both as "custom": the email set in the UI, and the one an installer
	// built with --end-user-email reports when nothing was set in the UI.
	for _, source := range []string{fleet.DeviceMappingCustomOverride, fleet.DeviceMappingCustomInstaller} {
		if err := ds.ReplaceHostDeviceMapping(ctx, host.ID, nil, source); err != nil {
			return customUsedByResponse{Err: ctxerr.Wrap(ctx, err, "remove used by email")}, nil
		}
	}
	keyvals := []any{"host_id", host.ID}
	if vc, ok := viewer.FromContext(ctx); ok && vc.User != nil {
		keyvals = append(keyvals, "user_id", vc.User.ID, "user_email", vc.User.Email)
	}
	customUsedBy.logger.InfoContext(ctx, "custom used by: email removed", keyvals...)
	customLogHost(ctx, svc, customLogUsedByRemoved, host, nil)

	mappings, err := ds.ListHostDeviceMapping(ctx, host.ID)
	if err != nil {
		return customUsedByResponse{Err: ctxerr.Wrap(ctx, err, "list device mapping")}, nil
	}
	return customUsedByResponse{HostID: host.ID, DeviceMapping: mappings}, nil
}
