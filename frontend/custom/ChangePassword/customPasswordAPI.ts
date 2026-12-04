// CUSTOM: passwords. Client for our "change password" endpoints.
import sendRequest from "services";

export type CustomPasswordStatus =
  | "pending"
  | "ready"
  | "done"
  | "expired"
  | "failed"
  | "canceled";

export type CustomPasswordSignOutResult =
  | "done"
  | "not_signed_in"
  | "started"
  | "failed"
  | "unknown";

/** One request to change an account's password on a device. */
export interface ICustomPasswordChange {
  id: number;
  username: string;
  /** The user must choose a new password at the next sign-in. */
  force_change: boolean;
  /** IT typed the password; else the device made it. */
  typed: boolean;
  /** The account was to be signed out of the device right after the change. */
  sign_out: boolean;
  /**
   * What came of that, once the device has answered. done: signed out. not_signed_in:
   * there was nothing to sign out. started, failed, unknown: also put into words in
   * `note`.
   */
  sign_out_result?: CustomPasswordSignOutResult;
  /**
   * pending: on its way to the device. ready: the password the device made can be
   * read. done: the typed password was set (nothing to read). expired: it could be
   * read, and is no longer kept. failed, canceled: see `detail`.
   */
  status: CustomPasswordStatus;
  detail?: string;
  /** What the device remarked about a change that worked. */
  note?: string;
  requested_by: string;
  requested_at: string;
  changed_at?: string;
  readable_until?: string;
  views: number;
  last_viewed_at?: string;
  last_viewed_by?: string;
}

export interface ICustomPasswordOverview {
  host_id: number;
  /** False on platforms where this is not built yet. */
  supported: boolean;
  /** False when the server has no escrow key to keep a new password safe with. */
  configured: boolean;
  /** The device's local accounts, from its inventory. */
  accounts: string[];
  /** The most recent request for this device. */
  latest: ICustomPasswordChange | null;
  /** How long a new password can be read in Fleet. */
  keep_hours: number;
}

export interface ICustomRevealedPassword {
  username: string;
  password: string;
}

const path = (hostId: number) =>
  `/latest/fleet/custom/hosts/${hostId}/password`;

export default {
  status: (hostId: number): Promise<ICustomPasswordOverview> =>
    sendRequest("GET", path(hostId)),

  /**
   * With no password, the device makes a random one. signOut: the account is signed
   * out of the device right after the change.
   */
  change: (
    hostId: number,
    username: string,
    forceChange: boolean,
    password?: string,
    signOut?: boolean
  ): Promise<ICustomPasswordOverview> =>
    sendRequest("POST", path(hostId), {
      username,
      force_change: forceChange,
      ...(password ? { password } : {}),
      ...(signOut ? { sign_out: true } : {}),
    }),

  /** Recorded on the server each time. */
  reveal: (
    hostId: number,
    changeId: number
  ): Promise<ICustomRevealedPassword> =>
    sendRequest("POST", `${path(hostId)}/reveal`, { change_id: changeId }),
};
