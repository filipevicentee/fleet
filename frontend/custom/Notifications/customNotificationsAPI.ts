// CUSTOM: notifications. Client for our notification and script-run endpoints.
import sendRequest from "services";

export type CustomNotificationType =
  | "policy_failed"
  | "fix_did_not_help"
  | "script_failed"
  | "check_not_answering"
  | "recovery_key_shown"
  | "new_device"
  | "password_changed"
  | "password_shown"
  | "erase_requested"
  | "erase_started"
  | "erase_failed"
  | "erase_not_stopped"
  | "erase_unconfirmed"
  | "erase_unclear"
  | "erase_dismissed"
  | "lock_requested"
  | "lock_done"
  | "lock_lifted"
  | "lock_failed"
  | "lock_unclear"
  | "lock_not_restarted"
  | "lock_key_kept"
  | "app_requested"
  | "app_install_failed";

export interface ICustomNotification {
  id: number;
  type: CustomNotificationType;
  host_id: number;
  /** The device's name now, or the name it had if it was deleted from Fleet. */
  host_name: string;
  host_exists: boolean;
  /** Fleet's platform of a device that still exists: "windows", "darwin", ... */
  host_platform?: string;
  policy_id?: number;
  policy_name?: string;
  script_name?: string;
  /** Who did it (for "recovery key shown", "password changed" and "password shown"). */
  actor?: string;
  detail?: string;
  /** For the App catalog's entries: the app. In a request, as the person typed it. */
  subject?: string;
  /** The web address the person gave with a request, as typed. */
  link?: string;
  created_at: string;
  closed_at?: string;
  /** "resolved" when the problem went away by itself, else who marked it as done. */
  closed_by?: string;
  /** False for the kinds that are only a record to read. */
  needs_attention: boolean;
  open: boolean;
}

/** Which entries to list. */
export type CustomNotificationFilter = "attention" | "info" | "closed" | "all";

export interface ICustomNotificationsResponse {
  notifications: ICustomNotification[];
  /** Open entries that need attention, whatever is listed. */
  open_count: number;
}

/** A script our Fleet ran on a device: for a failing policy, by itself, or from a button. */
export interface ICustomScriptRun {
  id: number;
  host_id: number;
  host_name: string;
  host_exists: boolean;
  script_name: string;
  source: "policy" | "system" | "user" | "device";
  policy_id?: number;
  policy_name?: string;
  user_email?: string;
  execution_id: string;
  queued_at: string;
  finished_at?: string;
  /** null while it has not finished, and for a run that was canceled. */
  exit_code: number | null;
  summary?: string;
}

const base = "/latest/fleet/custom/notifications";

export default {
  /** `type` narrows the list to one kind of entry; "" is every kind. */
  list: (
    show: CustomNotificationFilter,
    type: CustomNotificationType | "" = ""
  ): Promise<ICustomNotificationsResponse> =>
    sendRequest(
      "GET",
      `${base}?show=${show}${type ? `&type=${encodeURIComponent(type)}` : ""}`
    ),

  count: (): Promise<{ open: number }> => sendRequest("GET", `${base}/count`),

  done: (id: number) => sendRequest("POST", `${base}/${id}/done`),

  /** Every run, or only the ones a failing policy started. */
  runs: (policyId?: number): Promise<{ runs: ICustomScriptRun[] }> =>
    sendRequest(
      "GET",
      `/latest/fleet/custom/script_runs${
        policyId ? `?policy_id=${policyId}` : ""
      }`
    ),
};
