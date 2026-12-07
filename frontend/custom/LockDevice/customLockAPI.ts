// CUSTOM: lock. Client for our "lock device" endpoints.
import sendRequest from "services";

export type CustomLockStatus =
  | "pending"
  | "locked"
  | "failed"
  | "canceled"
  | "unclear";

/** One request to lock a device. */
export interface ICustomLock {
  id: number;
  /**
   * pending: queued for the device, or picked up by it and not answered yet (see
   * `picked_up_at`). locked: the device took the TPM key off its drive and asks for its
   * recovery key at every start, until `unlocked_at`. failed: the device said that it did
   * not lock itself (see `detail`). canceled: withdrawn. unclear: the device had the lock
   * and did not say what became of it (it may be locked), until `unlocked_at`.
   */
  status: CustomLockStatus;
  /** The server's words for this state. They never claim more than Fleet knows. */
  detail?: string;
  requested_by: string;
  requested_at: string;
  /** When the device fetched the lock. From then on it cannot be withdrawn. */
  picked_up_at?: string;
  locked_at?: string;
  /** When the device reported again and Fleet made sure that it starts by itself. */
  unlocked_at?: string;
  canceled_at?: string;
  canceled_by?: string;
  /** The recovery key that opens the device (the recovery screen shows the same ID). */
  recovery_key_id?: string;
  /** Locked, but not restarted since: it is not showing the recovery screen yet. */
  not_restarted?: boolean;
  /** Still queued and not picked up. */
  can_withdraw?: boolean;
}

export interface ICustomLockOverview {
  host_id: number;
  /** False on platforms where this is not built yet. */
  supported: boolean;
  /** Whether the one asking may lock devices (global admins). */
  can_lock: boolean;
  /** What has to be typed to confirm. */
  name: string;
  /** Tells two devices of one name apart. */
  serial?: string;
  /** Why this device cannot be locked now: Fleet could not unlock it again. */
  key_problem?: string;
  latest: ICustomLock | null;
}

const path = (hostId: number) => `/latest/fleet/custom/hosts/${hostId}/lock`;

/** One key for everything that shows a device's lock state, so that they agree. */
export const lockQueryKey = (hostId: number) => ["custom-lock", hostId];

export default {
  status: (hostId: number): Promise<ICustomLockOverview> =>
    sendRequest("GET", path(hostId)),

  lock: (hostId: number, confirm: string): Promise<ICustomLockOverview> =>
    sendRequest("POST", path(hostId), { confirm }),

  cancel: (hostId: number): Promise<ICustomLockOverview> =>
    sendRequest("POST", `${path(hostId)}/cancel`),
};
