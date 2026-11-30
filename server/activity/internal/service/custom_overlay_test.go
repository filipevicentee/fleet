package service

// CUSTOM: hostnames. Guards the two hooks in handler.go: both activity list endpoints
// pass their result through api.ApplyCustomActivityOverlay. Not parallel: it sets a
// package-level variable.

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/fleetdm/fleet/v4/server/activity/api"
	api_http "github.com/fleetdm/fleet/v4/server/activity/api/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type customOverlayStubService struct {
	mockService
}

func customOverlayTestActivity() []*api.Activity {
	details := json.RawMessage(`{"host_id":1,"host_display_name":"original"}`)
	return []*api.Activity{{ID: 1, Type: "ran_script", Details: &details}}
}

func (*customOverlayStubService) ListActivities(context.Context, api.ListOptions) ([]*api.Activity, *api.PaginationMetadata, error) {
	return customOverlayTestActivity(), &api.PaginationMetadata{}, nil
}

func (*customOverlayStubService) ListHostPastActivities(context.Context, uint, api.ListOptions) ([]*api.Activity, *api.PaginationMetadata, error) {
	return customOverlayTestActivity(), &api.PaginationMetadata{}, nil
}

func TestCustomActivityOverlayHooks(t *testing.T) {
	old := api.CustomActivityOverlay
	t.Cleanup(func() { api.CustomActivityOverlay = old })

	calls := 0
	api.CustomActivityOverlay = func(_ context.Context, activities []*api.Activity) {
		calls++
		renamed := json.RawMessage(`{"host_id":1,"host_display_name":"renamed"}`)
		activities[0].Details = &renamed
	}
	svc := &customOverlayStubService{}

	global := listActivitiesEndpoint(t.Context(), &api_http.ListActivitiesRequest{}, svc).(api_http.ListActivitiesResponse)
	require.NoError(t, global.Err)
	require.Len(t, global.Activities, 1)
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"renamed"}`, string(*global.Activities[0].Details))

	host := listHostPastActivitiesEndpoint(t.Context(), &api_http.ListHostPastActivitiesRequest{HostID: 1}, svc).(api_http.ListHostPastActivitiesResponse)
	require.NoError(t, host.Err)
	require.Len(t, host.Activities, 1)
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"renamed"}`, string(*host.Activities[0].Details))
	assert.Equal(t, 2, calls)

	// Without an overlay (Fleet's default), activities pass through untouched.
	api.CustomActivityOverlay = nil
	plain := listActivitiesEndpoint(t.Context(), &api_http.ListActivitiesRequest{}, svc).(api_http.ListActivitiesResponse)
	assert.JSONEq(t, `{"host_id":1,"host_display_name":"original"}`, string(*plain.Activities[0].Details))
}
