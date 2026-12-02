// CUSTOM: recoverykeys. Client for our recovery key endpoints.
import sendRequest from "services";

/** A key Fleet holds, without its recovery password. */
export interface ICustomRecoveryKeyInfo {
  recovery_key_id: string;
  volume?: string;
  stored_at: string;
  /** False while the device has not yet answered that it keeps this key. */
  confirmed: boolean;
}

/** Never contains a recovery password. */
export interface ICustomRecoveryKeyStatus {
  host_id: number;
  /** False when the server has no escrow key, so it can't store or show keys. */
  configured: boolean;
  /** The keys that may open the disk now; empty when Fleet holds none. Two while a key is being replaced. */
  keys: ICustomRecoveryKeyInfo[];
  /** One of our BitLocker scripts is on its way to the device or running. */
  busy: boolean;
  last_viewed_at?: string;
  last_viewed_by?: string;
}

export interface ICustomRevealedKey extends ICustomRecoveryKeyInfo {
  recovery_password: string;
}

export interface ICustomRecoveryKeyReveal {
  host_id: number;
  keys: ICustomRevealedKey[];
}

/** A key of a device that was deleted from Fleet. */
export interface ICustomArchivedKey {
  id: number;
  host_id: number;
  /** The name the device had in Fleet. */
  host_name: string;
  hostname: string;
  /** The Windows computer name, as the device itself stated it. */
  computer: string;
  hardware_serial: string;
  recovery_key_id: string;
  volume: string;
  stored_at: string;
  confirmed: boolean;
  last_viewed_at?: string;
}

const path = (hostId: number) =>
  `/latest/fleet/custom/hosts/${hostId}/recovery_key`;
const archive = "/latest/fleet/custom/recovery_keys/archive";

export default {
  getStatus: (hostId: number): Promise<ICustomRecoveryKeyStatus> =>
    sendRequest("GET", path(hostId)),

  /** Every call is recorded on the server as a view of the key. */
  reveal: (hostId: number): Promise<ICustomRecoveryKeyReveal> =>
    sendRequest("POST", `${path(hostId)}/reveal`),

  /**
   * Runs the built-in BitLocker script on the device: it turns BitLocker on and sends
   * the key to Fleet. With replace it makes a new key although Fleet holds the current one.
   */
  run: (hostId: number, replace: boolean): Promise<{ execution_id: string }> =>
    sendRequest("POST", `${path(hostId)}/run`, { replace }),

  /** Admins only. */
  archive: (query: string): Promise<{ keys: ICustomArchivedKey[] }> =>
    sendRequest(
      "GET",
      query ? `${archive}?query=${encodeURIComponent(query)}` : archive
    ),

  /** Admins only. Every call is recorded on the server as a view of the key. */
  revealArchived: (id: number): Promise<ICustomRecoveryKeyReveal> =>
    sendRequest("POST", `${archive}/${id}/reveal`),
};
