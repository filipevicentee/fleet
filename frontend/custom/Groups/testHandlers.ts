// CUSTOM: groups. Default answers for our endpoints in Fleet's own Jest suites, where the
// group shown next to a host or policy would otherwise make a real network request.
import { http, HttpResponse } from "msw";

const base = "/api/latest/fleet/custom/groups";

export default [
  http.get(base, () => HttpResponse.json({ groups: [] })),
  http.get(`${base}/assignments`, () =>
    HttpResponse.json({ host_groups: {}, policy_groups: {} })
  ),
];
