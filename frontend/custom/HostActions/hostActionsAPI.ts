// CUSTOM: hostactions. Client for our quick action endpoint.
import sendRequest from "services";

export type HostQuickAction = "restart" | "shutdown";

export interface IHostQuickActionResponse {
  host_id: number;
  action: HostQuickAction;
  execution_id: string;
}

export default {
  run: (
    hostId: number,
    action: HostQuickAction
  ): Promise<IHostQuickActionResponse> =>
    sendRequest(
      "POST",
      `/latest/fleet/custom/hosts/${hostId}/actions/${action}`
    ),
};
