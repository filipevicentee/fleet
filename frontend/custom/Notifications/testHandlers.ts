// CUSTOM: notifications, automation. Default answers for our endpoints in Fleet's own
// Jest suites, where the open count in the top menu, the "On failure" column of the
// policies list and the runs on a policy's page would otherwise make real network requests.
import { http, HttpResponse } from "msw";

const base = "/api/latest/fleet/custom";

export default [
  http.get(`${base}/notifications/count`, () => HttpResponse.json({ open: 0 })),
  http.get(`${base}/automation`, () =>
    HttpResponse.json({ enabled: true, policies: {}, scripts: [] })
  ),
  http.get(`${base}/script_runs`, () => HttpResponse.json({ runs: [] })),
  // The marker next to a Windows host's name asks whether an erase is on its way.
  http.get(`${base}/hosts/:id/erase`, () =>
    HttpResponse.json({
      host_id: 0,
      supported: true,
      can_erase: false,
      name: "",
      latest: null,
    })
  ),
];
