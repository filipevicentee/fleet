// CUSTOM: recoverykeys. Client for our recovery key endpoints.
import sendRequest from "services";

/** Never contains the recovery password. */
export interface ICustomRecoveryKeyStatus {
  host_id: number;
  /** False when the server has no escrow key, so it can't reveal keys. */
  configured: boolean;
  /** False when no key has been escrowed for the host. */
  available: boolean;
  recovery_key_id?: string;
  volume?: string;
  escrowed_at?: string;
  last_viewed_at?: string;
  last_viewed_by?: string;
}

export interface ICustomRecoveryKeyReveal {
  host_id: number;
  recovery_key_id: string;
  recovery_password: string;
  volume: string;
  escrowed_at: string;
}

const path = (hostId: number) =>
  `/latest/fleet/custom/hosts/${hostId}/recovery_key`;

export default {
  getStatus: (hostId: number): Promise<ICustomRecoveryKeyStatus> =>
    sendRequest("GET", path(hostId)),

  /** Every call is recorded on the server as a view of the key. */
  reveal: (hostId: number): Promise<ICustomRecoveryKeyReveal> =>
    sendRequest("POST", `${path(hostId)}/reveal`),
};
