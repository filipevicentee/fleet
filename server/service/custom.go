package service

// CUSTOM: core. Shared entry points for all custom features. Fleet's code calls exactly
// these two: serve.go calls InitCustom at startup, handler.go calls attachCustomRoutes.
// A new feature is added here, not with another hook in those files.

import (
	"context"
	"log/slog"

	"github.com/fleetdm/fleet/v4/server/fleet"
	eu "github.com/fleetdm/fleet/v4/server/platform/endpointer"
	common_mysql "github.com/fleetdm/fleet/v4/server/platform/mysql"
)

// InitCustom starts every custom feature. Called once from `fleet serve`.
func InitCustom(ctx context.Context, ds fleet.Datastore, dbConns *common_mysql.DBConnections, logger *slog.Logger) {
	InitCustomHostNames(ctx, ds, dbConns, logger)
	InitCustomRecoveryKeys(ctx, ds, dbConns, logger)
	InitCustomGroups(ctx, ds, dbConns, logger)
	InitCustomUsedBy(ctx, ds, logger)
	InitCustomHostActions(ctx, ds, logger)
}

// attachCustomRoutes registers every custom API endpoint.
func attachCustomRoutes(ue *eu.CommonEndpointer[handlerFunc]) {
	attachCustomHostNameRoutes(ue)
	attachCustomRecoveryKeyRoutes(ue)
	attachCustomGroupRoutes(ue)
	attachCustomUsedByRoutes(ue)
	attachCustomHostActionRoutes(ue)
}
