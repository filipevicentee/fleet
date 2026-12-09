// CUSTOM: builtinpolicies. Path and cache key, kept apart from the page so that the marks
// on Fleet's own screens do not pull the page into their bundles.
import URL_PREFIX from "router/url_prefix";

export const BUILTIN_POLICIES_PATH = `${URL_PREFIX}/policies/built-in`;
export const BUILTIN_POLICIES_QUERY_KEY = ["custom-builtin-policies"];
