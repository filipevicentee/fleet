// CUSTOM: usedby. Sets the "Used by" email through Fleet's free device mapping API.
// Fleet has no call to remove it, so that goes to an endpoint of our own.
import sendRequest from "services";

export default {
  setUsedBy: (hostId: number, email: string) =>
    sendRequest("PUT", `/latest/fleet/hosts/${hostId}/device_mapping`, {
      source: "custom",
      email,
    }),

  removeUsedBy: (hostId: number) =>
    sendRequest("DELETE", `/latest/fleet/custom/hosts/${hostId}/used_by`),
};
