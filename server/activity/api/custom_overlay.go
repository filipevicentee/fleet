package api

// CUSTOM: hostnames. Lets our code (server/service/custom_host_names.go) replace host
// names in listed activities with the custom display names. It is a plain function
// variable so that this package keeps having no dependency on the rest of Fleet.

import "context"

// CustomActivityOverlay, when set, is called with every list of activities before it is
// returned by the API. It may modify the activities' Details in place.
var CustomActivityOverlay func(ctx context.Context, activities []*Activity)

// ApplyCustomActivityOverlay is hooked into the activity list endpoints.
func ApplyCustomActivityOverlay(ctx context.Context, activities []*Activity) []*Activity {
	if overlay := CustomActivityOverlay; overlay != nil && len(activities) > 0 {
		overlay(ctx, activities)
	}
	return activities
}
