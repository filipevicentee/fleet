// CUSTOM: automation. Client for our policy automation endpoints: what happens when a
// device fails a policy.
import sendRequest from "services";

export type CustomPolicyAction = "check" | "notify" | "script";
export type CustomWhenExhausted = "notify" | "nothing";

export interface ICustomPolicyAutomation {
  policy_id: number;
  action: CustomPolicyAction;
  /** "builtin:<name>", "saved:<id of a saved script>" or "" for none. */
  script_windows: string;
  script_macos: string;
  /** How many times the script may run for one failure. */
  attempts: number;
  /** How long after a run "still failing" starts to count. */
  wait_minutes: number;
  when_exhausted: CustomWhenExhausted;
  paused: boolean;
}

/** A script a policy can be set to run. */
export interface ICustomScriptChoice {
  value: string;
  name: string;
  platform: "windows" | "darwin";
  builtin: boolean;
}

export interface ICustomAutomationOverview {
  /** The switch for all automatic script runs. */
  enabled: boolean;
  /** Policies set to something other than "check only", by policy ID. */
  policies: Record<string, ICustomPolicyAutomation>;
  scripts: ICustomScriptChoice[];
}

export const DEFAULT_AUTOMATION: Omit<ICustomPolicyAutomation, "policy_id"> = {
  action: "check",
  script_windows: "",
  script_macos: "",
  attempts: 1,
  wait_minutes: 60,
  when_exhausted: "notify",
  paused: false,
};

const base = "/latest/fleet/custom/automation";

export default {
  overview: (): Promise<ICustomAutomationOverview> => sendRequest("GET", base),

  setEnabled: (enabled: boolean): Promise<ICustomAutomationOverview> =>
    sendRequest("PUT", base, { enabled }),

  setPolicy: (
    policyId: number,
    settings: Omit<ICustomPolicyAutomation, "policy_id">
  ): Promise<{ automation: ICustomPolicyAutomation }> =>
    sendRequest("PUT", `${base}/policies/${policyId}`, settings),
};
