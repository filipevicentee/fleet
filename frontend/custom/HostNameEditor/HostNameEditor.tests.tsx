// CUSTOM: hostnames
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import customHostNamesAPI from "./customHostNamesAPI";
import HostNameEditor from "./HostNameEditor";

jest.mock("./customHostNamesAPI");

const mockedAPI = customHostNamesAPI as jest.Mocked<typeof customHostNamesAPI>;
const host = { id: 7, display_name: "Lisbon-MBP-042" };

const renderAs = (role: "admin" | "maintainer" | "observer") =>
  createCustomRenderer({
    withBackendMock: true,
    context: {
      app: {
        isGlobalAdmin: role === "admin",
        isGlobalMaintainer: role === "maintainer",
        isGlobalObserver: role === "observer",
      },
    },
  });

describe("HostNameEditor", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.getHostName.mockResolvedValue({
      host_id: 7,
      display_name: "Lisbon-MBP-042",
      original_name: "Johns-MacBook-Pro",
    });
  });

  it("is hidden for observers and on the end-user device page", () => {
    renderAs("observer")(<HostNameEditor host={host} />);
    expect(
      screen.queryByRole("button", { name: "Edit display name" })
    ).not.toBeInTheDocument();

    renderAs("admin")(<HostNameEditor host={host} deviceUser />);
    expect(
      screen.queryByRole("button", { name: "Edit display name" })
    ).not.toBeInTheDocument();
  });

  it("shows the original name and offers no way to delete the display name", async () => {
    const { user } = renderAs("maintainer")(<HostNameEditor host={host} />);
    await user.click(screen.getByRole("button", { name: "Edit display name" }));

    expect(
      await screen.findByText(
        "Original name reported by the device: Johns-MacBook-Pro"
      )
    ).toBeVisible();
    expect(screen.getByRole("textbox", { name: "Display name" })).toHaveValue(
      "Lisbon-MBP-042"
    );
    expect(
      screen.queryByRole("button", { name: /reset|delete|remove/i })
    ).not.toBeInTheDocument();
  });

  it("saves the trimmed name", async () => {
    mockedAPI.setHostName.mockResolvedValue({
      host_id: 7,
      display_name: "Porto-MBP-001",
      original_name: "Johns-MacBook-Pro",
    });
    const { user } = renderAs("admin")(<HostNameEditor host={host} />);
    await user.click(screen.getByRole("button", { name: "Edit display name" }));
    await screen.findByText(/Original name reported by the device/);

    const input = screen.getByRole("textbox", { name: "Display name" });
    await user.clear(input);
    await user.type(input, "  Porto-MBP-001 ");
    await user.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => {
      expect(mockedAPI.setHostName).toHaveBeenCalledWith(7, "Porto-MBP-001");
    });
    await waitFor(() => {
      expect(
        screen.queryByRole("textbox", { name: "Display name" })
      ).not.toBeInTheDocument();
    });
  });

  it("does not save an empty name", async () => {
    const { user } = renderAs("admin")(<HostNameEditor host={host} />);
    await user.click(screen.getByRole("button", { name: "Edit display name" }));
    await screen.findByText(/Original name reported by the device/);

    await user.clear(screen.getByRole("textbox", { name: "Display name" }));
    await user.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByText("Enter a display name")).toBeVisible();
    expect(mockedAPI.setHostName).not.toHaveBeenCalled();
  });
});
