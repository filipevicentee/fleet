// CUSTOM: builtinpolicies. Default answer for our endpoint in Fleet's own Jest suites,
// where the "Built-in" mark on a policy would otherwise make a real network request.
import { http, HttpResponse } from "msw";

export default [
  http.get("/api/latest/fleet/custom/builtin_policies", () =>
    HttpResponse.json({ sets: [], policy_ids: [], can_edit: false })
  ),
];
