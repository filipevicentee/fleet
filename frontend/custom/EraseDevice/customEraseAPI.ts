// CUSTOM: erase. Client for our "erase device" endpoints.
import sendRequest from "services";

export type CustomEraseStatus =
  | "pending"
  | "accepted"
  | "failed"
  | "canceled"
  | "unclear";

/** One request to erase a device. */
export interface ICustomErase {
  id: number;
  /**
   * pending: queued for the device, or picked up by it and not answered yet (see
   * `picked_up_at`). accepted: the device took it and is erasing itself, or has. failed:
   * the device said that it did not start (see `detail`). canceled: withdrawn. unclear:
   * the device had the erase and what became of it is not known (it may be erasing itself).
   */
  status: CustomEraseStatus;
  /** The server's words for this state. They never claim more than Fleet knows. */
  detail?: string;
  /** When the device fetched the erase. From then on it cannot be withdrawn. */
  picked_up_at?: string;
  /** Still queued and not picked up. */
  can_withdraw?: boolean;
  /**
   * For an accepted erase, once it can be told: "returned" (the device enrolled again
   * afterwards), "still_there" (the same agent went on reporting to Fleet: it was not
   * erased, or it was put back as it was) or "dismissed" (still there, and an admin
   * settled it).
   */
  outcome?: "returned" | "still_there" | "dismissed" | "";
  requested_by: string;
  requested_at: string;
  accepted_at?: string;
  canceled_at?: string;
  canceled_by?: string;
}

export interface ICustomEraseOverview {
  host_id: number;
  /** False on platforms where this is not built yet. */
  supported: boolean;
  /** Whether the one asking may erase devices (global admins). */
  can_erase: boolean;
  /** What has to be typed to confirm. */
  name: string;
  /** Tells two devices of one name apart. */
  serial?: string;
  latest: ICustomErase | null;
}

const path = (hostId: number) => `/latest/fleet/custom/hosts/${hostId}/erase`;

/** One key for everything that shows a device's erase state, so that they agree. */
export const eraseQueryKey = (hostId: number) => ["custom-erase", hostId];

export default {
  status: (hostId: number): Promise<ICustomEraseOverview> =>
    sendRequest("GET", path(hostId)),

  erase: (hostId: number, confirm: string): Promise<ICustomEraseOverview> =>
    sendRequest("POST", path(hostId), { confirm }),

  cancel: (hostId: number): Promise<ICustomEraseOverview> =>
    sendRequest("POST", `${path(hostId)}/cancel`),

  /** Settles an erase that did not go through, without asking for another. */
  dismiss: (hostId: number): Promise<ICustomEraseOverview> =>
    sendRequest("POST", `${path(hostId)}/dismiss`),
};
