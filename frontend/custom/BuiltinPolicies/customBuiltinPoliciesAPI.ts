// CUSTOM: builtinpolicies. Client for the policies that come with the server: a fixed
// list, in sets, each set turned on or off as a whole.
import sendRequest from "services";

export interface ICustomBuiltinPolicy {
  key: string;
  name: string;
  platform: string;
  description: string;
  query: string;
  /** In words: what a failing device gets when the set is first turned on. */
  on_failure: string;
  /** The policy in Fleet while the set is on. */
  policy_id?: number;
}

export interface ICustomBuiltinSet {
  key: string;
  name: string;
  description: string;
  enabled: boolean;
  updated_by?: string;
  updated_at?: string;
  policies: ICustomBuiltinPolicy[];
}

export interface ICustomBuiltinPolicies {
  sets: ICustomBuiltinSet[];
  /** Fleet's policies that are built-in ones right now. */
  policy_ids: number[];
  /** Whether the one asking may turn sets on and off. */
  can_edit: boolean;
}

const base = "/latest/fleet/custom/builtin_policies";

export default {
  overview: (): Promise<ICustomBuiltinPolicies> => sendRequest("GET", base),

  setEnabled: (
    key: string,
    enabled: boolean
  ): Promise<ICustomBuiltinPolicies> =>
    sendRequest("PUT", `${base}/${key}`, { enabled }),
};
