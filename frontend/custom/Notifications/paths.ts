// CUSTOM: notifications. Paths and cache keys shared with our other features, kept apart
// from the page so that using them does not pull the page into another screen's bundle.
import URL_PREFIX from "router/url_prefix";

export const NOTIFICATIONS_PATH = `${URL_PREFIX}/notifications`;
export const RUNS_PATH = `${NOTIFICATIONS_PATH}/runs`;
export const RECOVERY_KEY_ARCHIVE_PATH = `${URL_PREFIX}/recovery-keys/archive`;
export const AUTOMATION_QUERY_KEY = ["custom-automation"];
