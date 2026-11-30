// CUSTOM: groups. Client for our device group endpoints.
import sendRequest from "services";

export interface ICustomGroup {
  id: number;
  name: string;
  description: string;
  host_count: number;
  policy_count: number;
  /** An enroll secret that still exists puts new devices in this group. */
  has_enroll_secret?: boolean;
}

/** One of Fleet's global enroll secrets, with the group it leads to. */
export interface ICustomGroupEnrollSecret {
  /** How our API refers to the secret (its SHA-256). */
  id: string;
  secret: string;
  created_at: string;
  group_id: number | null;
}

export interface ICustomGroupHost {
  id: number;
  display_name: string;
  hostname: string;
  platform: string;
  hardware_serial: string;
}

export interface ICustomGroupDetail extends ICustomGroup {
  policy_ids: number[];
  hosts: ICustomGroupHost[];
}

/** Which group every host is in, and which groups every policy belongs to. */
export interface ICustomGroupAssignments {
  host_groups: Record<string, number>;
  /** A policy that is absent here applies to every host. */
  policy_groups: Record<string, number[]>;
}

export interface ICustomHostGroup {
  host_id: number;
  group: { id: number; name: string } | null;
}

const base = "/latest/fleet/custom/groups";

const SEARCH_PREFIX = "group:";

/** The hosts list search that shows exactly the hosts of a group. */
export const groupSearch = (name: string) => `${SEARCH_PREFIX}${name}`;

/** The hosts list search that shows the hosts that are in no group. */
export const NO_GROUP_SEARCH = SEARCH_PREFIX;

/**
 * The group a hosts list search filters by: its name, "" for "in no group", or undefined
 * when the search is not a group filter.
 */
export const groupOfSearch = (search: string): string | undefined => {
  const text = search.trim();
  return text.toLowerCase().startsWith(SEARCH_PREFIX)
    ? text.slice(SEARCH_PREFIX.length).trim()
    : undefined;
};

export default {
  list: (): Promise<{ groups: ICustomGroup[] }> => sendRequest("GET", base),

  assignments: (): Promise<ICustomGroupAssignments> =>
    sendRequest("GET", `${base}/assignments`),

  get: (id: number): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("GET", `${base}/${id}`),

  create: (
    name: string,
    description: string
  ): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("POST", base, { name, description }),

  modify: (
    id: number,
    name: string,
    description: string
  ): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("PATCH", `${base}/${id}`, { name, description }),

  destroy: (id: number) => sendRequest("DELETE", `${base}/${id}`),

  setPolicies: (
    id: number,
    policyIds: number[]
  ): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("PUT", `${base}/${id}/policies`, { policy_ids: policyIds }),

  addHosts: (
    id: number,
    hostIds: number[]
  ): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("POST", `${base}/${id}/hosts`, { host_ids: hostIds }),

  enrollSecrets: (): Promise<{ enroll_secrets: ICustomGroupEnrollSecret[] }> =>
    sendRequest("GET", `${base}/enroll_secrets`),

  /** secretId null leaves the group without an enroll secret. */
  setEnrollSecret: (
    id: number,
    secretId: string | null
  ): Promise<{ group: ICustomGroupDetail }> =>
    sendRequest("PUT", `${base}/${id}/enroll_secret`, { secret_id: secretId }),

  /** groupId null takes the host out of its group. */
  setHostGroup: (
    hostId: number,
    groupId: number | null
  ): Promise<ICustomHostGroup> =>
    sendRequest("PUT", `/latest/fleet/custom/hosts/${hostId}/group`, {
      group_id: groupId,
    }),
};
