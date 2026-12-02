// CUSTOM: notifications, automation. Default answers for our endpoints in Fleet's own
// Jest suites, where the open count in the top menu and the "On failure" column of the
// policies list would otherwise make real network requests.
import { http, HttpResponse } from "msw";

const base = "/api/latest/fleet/custom";

export default [
  http.get(`${base}/notifications/count`, () => HttpResponse.json({ open: 0 })),
  http.get(`${base}/automation`, () =>
    HttpResponse.json({ enabled: true, policies: {}, scripts: [] })
  ),
];
