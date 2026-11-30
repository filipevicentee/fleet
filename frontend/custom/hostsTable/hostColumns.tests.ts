// CUSTOM: hostcolumns. Guards the hook in HostTableConfig.tsx: the hosts table shows
// "User email" (our Used by email) and "Serial number" unless a user hid them.
import {
  defaultHiddenColumns,
  generateAvailableTableHeaders,
} from "pages/hosts/ManageHostsPage/HostTableConfig";

describe("hosts table default columns", () => {
  it("shows User email and Serial number by default", () => {
    expect(defaultHiddenColumns).not.toContain("device_mapping");
    expect(defaultHiddenColumns).not.toContain("hardware_serial");
  });

  it("still offers both columns, so the ids are the right ones", () => {
    const ids = generateAvailableTableHeaders({
      isFreeTier: true,
      isOnlyObserver: false,
    }).map((c) => (c as { id?: string }).id);
    expect(ids).toContain("device_mapping");
    expect(ids).toContain("hardware_serial");
  });

  it("keeps the rest of Fleet's hidden defaults", () => {
    expect(defaultHiddenColumns).toEqual(
      expect.arrayContaining(["hostname", "computer_name", "uuid"])
    );
  });
});
