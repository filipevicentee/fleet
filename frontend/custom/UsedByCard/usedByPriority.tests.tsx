// CUSTOM: usedby. Guards the hook in HostTableConfig.tsx: in the hosts table "User email"
// column, our "Used by" email (source "custom") wins over Chrome profile emails.
import { getPrimaryDeviceUser } from "pages/hosts/ManageHostsPage/HostTableConfig";

describe("hosts table User email column with Used by", () => {
  it("shows the Used by email first, with Chrome profiles in the tooltip", () => {
    const result = getPrimaryDeviceUser([
      { email: "ana.silva@gmail.com", source: "google_chrome_profiles" },
      { email: "it-setup@indiecampers.com", source: "google_chrome_profiles" },
      { email: "ana@indiecampers.com", source: "custom" },
    ]);
    expect(result.primaryEmail).toBe("ana@indiecampers.com");
    expect(result.suffixCount).toBe(2);
    expect(result.tooltipLines[0]).toBe("ana@indiecampers.com");
  });

  it("shows a single email once when Chrome uses the same address", () => {
    const result = getPrimaryDeviceUser([
      { email: "ana@indiecampers.com", source: "google_chrome_profiles" },
      { email: "ana@indiecampers.com", source: "custom" },
    ]);
    expect(result.primaryEmail).toBe("ana@indiecampers.com");
    expect(result.suffixCount).toBe(0);
  });
});
