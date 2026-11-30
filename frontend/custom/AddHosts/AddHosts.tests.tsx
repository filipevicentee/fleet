// CUSTOM: addhosts
import { screen } from "@testing-library/react";
import { noop } from "lodash";
import React from "react";

import createMockConfig from "__mocks__/configMock";
import AddHostsModal from "components/AddHostsModal";
import { createCustomRenderer } from "test/test-utils";

import { customInstallerCommand } from ".";

const FLEET_WINDOWS =
  "fleetctl package --type=msi --enable-scripts --fleet-desktop --fleet-url=https://fleet.example.com --enroll-secret=SECRET";
const OURS =
  "CUSTOM_FLEET_DESKTOP=build/custom/fleet-desktop.exe ./build/fleetctl package --type=msi --enable-scripts --fleet-desktop --disable-updates --fleet-url=https://fleet.example.com --enroll-secret=SECRET --fleet-certificate=/mnt/c/Users/admin/fleet-deployment/rootCA.pem --outfile /mnt/c/Users/admin/Downloads/fleet-custom.msi";

describe("Add hosts: our installer command", () => {
  it("turns Fleet's Windows workstation command into ours", () => {
    expect(customInstallerCommand("msi", FLEET_WINDOWS)).toBe(OURS);
  });

  it("leaves every other command as Fleet shows it", () => {
    // A server has no tray app, so nothing of ours goes into its installer.
    const server = FLEET_WINDOWS.replace("--fleet-desktop ", "");
    expect(customInstallerCommand("msi", server)).toBe(server);
    // Our Mac tray app does not exist yet; Linux has none.
    ["pkg", "deb", "advanced"].forEach((type) => {
      const command = FLEET_WINDOWS.replace("msi", type);
      expect(customInstallerCommand(type, command)).toBe(command);
    });
  });

  it("shows our command on the dialog's Windows tab, and Fleet's on the others", async () => {
    const render = createCustomRenderer({
      withBackendMock: true,
      context: { app: { isPreviewMode: false, config: createMockConfig() } },
    });
    const { user } = render(
      <AddHostsModal
        isAnyTeamSelected
        enrollSecret="abcdefg12345678"
        isLoading={false}
        onCancel={noop}
      />
    );

    await user.click(screen.getByRole("tab", { name: "Windows" }));
    const windows = screen.getByRole("textbox") as HTMLTextAreaElement;
    expect(windows.value).toMatch(
      /^CUSTOM_FLEET_DESKTOP=build\/custom\/fleet-desktop\.exe \.\/build\/fleetctl package --type=msi /
    );
    expect(windows.value).toContain(
      "--fleet-desktop --disable-updates --fleet-url="
    );
    expect(windows.value).toContain("--enroll-secret=abcdefg12345678 ");
    expect(windows.value).toMatch(/--outfile \S+fleet-custom\.msi$/);
    expect(screen.getByText(/does not update itself/)).toBeVisible();

    // Fleet's Server option drops the tray app, and with it everything of ours.
    await user.click(screen.getByLabelText("Server"));
    expect((screen.getByRole("textbox") as HTMLTextAreaElement).value).toMatch(
      /^fleetctl package --type=msi /
    );
    expect(
      screen.queryByText(/does not update itself/)
    ).not.toBeInTheDocument();

    await user.click(screen.getByRole("tab", { name: "macOS" }));
    expect(screen.getByText(/fleetctl package --type=pkg/)).toBeInTheDocument();
    expect(screen.queryByText(/CUSTOM_FLEET_DESKTOP/)).not.toBeInTheDocument();
  });
});
