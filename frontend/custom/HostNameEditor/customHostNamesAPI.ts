// CUSTOM: hostnames. Client for our custom host display name endpoints.
import sendRequest from "services";

export interface ICustomHostName {
  host_id: number;
  /** The name shown in Fleet. */
  display_name: string;
  /** The name the host reports itself (computer name or hostname). */
  original_name: string;
}

const path = (hostId: number) => `/latest/fleet/custom/hosts/${hostId}/name`;

export default {
  getHostName: (hostId: number): Promise<ICustomHostName> =>
    sendRequest("GET", path(hostId)),

  setHostName: (hostId: number, name: string): Promise<ICustomHostName> =>
    sendRequest("PUT", path(hostId), { name }),
};
