package fleet

// CUSTOM: core. Switches that our custom features (server/service/custom_*.go) set at
// startup and that other packages read. They live here because both the service and the
// datastore packages already import this one.

import "sync/atomic"

// CustomHostNamesReady is true once the custom_host_names table exists. The datastore
// only references that table in host search SQL when this is set, so Fleet's own
// behavior (and its tests, which never set it) is unchanged without our feature.
var CustomHostNamesReady atomic.Bool

// CustomGroupsReady is true once the custom group tables exist. The datastore only
// references them (policy scope, "group:" host search) when this is set, for the same
// reason as CustomHostNamesReady.
var CustomGroupsReady atomic.Bool
