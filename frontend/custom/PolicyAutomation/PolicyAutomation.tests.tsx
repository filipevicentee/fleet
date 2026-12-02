// CUSTOM: automation
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import customAutomationAPI, {
  ICustomAutomationOverview,
} from "./customAutomationAPI";
import {
  automationSummary,
  PolicyAutomationCell,
  waitLabel,
} from "./PolicyAutomation";

jest.mock("./customAutomationAPI", () => ({
  __esModule: true,
  ...jest.requireActual("./customAutomationAPI"),
  default: { overview: jest.fn(), setEnabled: jest.fn(), setPolicy: jest.fn() },
}));

const mockedAPI = customAutomationAPI as jest.Mocked<
  typeof customAutomationAPI
>;

const BITLOCKER = "BitLocker: turn on and store the recovery key";
const overview: ICustomAutomationOverview = {
  enabled: true,
  policies: {
    "2": {
      policy_id: 2,
      action: "notify",
      script_windows: "",
      script_macos: "",
      attempts: 1,
      wait_minutes: 60,
      when_exhausted: "notify",
      paused: false,
    },
    "3": {
      policy_id: 3,
      action: "script",
      script_windows: "builtin:bitlocker",
      script_macos: "",
      attempts: 2,
      wait_minutes: 1440,
      when_exhausted: "notify",
      paused: false,
    },
  },
  scripts: [
    {
      value: "builtin:bitlocker",
      name: BITLOCKER,
      platform: "windows",
      builtin: true,
    },
    { value: "saved:5", name: "fix.ps1", platform: "windows", builtin: false },
    { value: "saved:6", name: "fix.sh", platform: "darwin", builtin: false },
  ],
};

const fresh = { id: 1, name: "Screen lock", platform: "darwin,windows" };
const notifying = {
  id: 2,
  name: "Key protectors are ours",
  platform: "windows",
};
const fixing = { id: 3, name: "BitLocker is on", platform: "windows" };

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

describe("automationSummary", () => {
  it("puts a policy's setting in a few words", () => {
    expect(automationSummary(undefined)).toBe("Check only");
    expect(automationSummary(overview.policies["2"])).toBe("Notify");
    expect(automationSummary(overview.policies["3"])).toBe(
      "Run script, 2 attempts"
    );
    expect(
      automationSummary({
        ...overview.policies["3"],
        attempts: 1,
        paused: true,
      })
    ).toBe("Run script (paused)");
    expect(waitLabel(1440)).toBe("1 day");
    expect(waitLabel(45)).toBe("45 minutes");
  });
});

describe("PolicyAutomationCell", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.overview.mockResolvedValue(overview);
    mockedAPI.setPolicy.mockImplementation((id, settings) =>
      Promise.resolve({ automation: { policy_id: id, ...settings } })
    );
  });

  it("shows what each policy does, as plain text for observers", async () => {
    renderAs("observer")(
      <>
        <PolicyAutomationCell policy={fresh} />
        <PolicyAutomationCell policy={notifying} />
        <PolicyAutomationCell policy={fixing} />
      </>
    );
    expect(await screen.findByText("Check only")).toBeVisible();
    expect(screen.getByText("Notify")).toBeVisible();
    expect(screen.getByText("Run script, 2 attempts")).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("opens with the policy's saved settings", async () => {
    const { user } = renderAs("admin")(
      <PolicyAutomationCell policy={fixing} />
    );
    await user.click(
      await screen.findByRole("button", {
        name: /When a device fails BitLocker is on/,
      })
    );

    expect(screen.getByRole("radio", { name: /Run a script/ })).toBeChecked();
    expect(screen.getByText(BITLOCKER)).toBeVisible();
    expect(screen.getByText("1 day")).toBeVisible();
    // A policy for Windows only has no macOS script to choose.
    expect(
      screen.queryByRole("combobox", { name: "Script for macOS" })
    ).not.toBeInTheDocument();
  });

  it("does not save 'Run a script' without a script", async () => {
    const { user } = renderAs("maintainer")(
      <PolicyAutomationCell policy={fresh} />
    );
    await user.click(await screen.findByRole("button", { name: /Check only/ }));
    // Nothing but the three choices until a script is wanted.
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();

    await user.click(screen.getByRole("radio", { name: /Run a script/ }));
    expect(
      screen.getByRole("combobox", { name: "Script for macOS" })
    ).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Choose a script")).toBeVisible();
    expect(mockedAPI.setPolicy).not.toHaveBeenCalled();

    await user.click(
      screen.getByRole("combobox", { name: "Script for Windows" })
    );
    await user.click(await screen.findByText("fix.ps1"));
    await user.click(screen.getByRole("combobox", { name: "Wait" }));
    await user.click(await screen.findByText("4 hours"));
    await user.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(mockedAPI.setPolicy).toHaveBeenCalledWith(1, {
        action: "script",
        script_windows: "saved:5",
        script_macos: "",
        attempts: 1,
        wait_minutes: 240,
        when_exhausted: "notify",
        paused: false,
      })
    );
  });

  it("offers each platform only its own scripts", async () => {
    const { user } = renderAs("admin")(<PolicyAutomationCell policy={fresh} />);
    await user.click(await screen.findByRole("button", { name: /Check only/ }));
    await user.click(screen.getByRole("radio", { name: /Run a script/ }));

    await user.click(
      screen.getByRole("combobox", { name: "Script for macOS" })
    );
    expect(await screen.findByText("fix.sh")).toBeVisible();
    expect(screen.queryByText("fix.ps1")).not.toBeInTheDocument();
    expect(screen.queryByText(BITLOCKER)).not.toBeInTheDocument();
  });

  it("saves 'Notify' and 'Check only' without script settings", async () => {
    const { user } = renderAs("admin")(
      <PolicyAutomationCell policy={fixing} />
    );
    await user.click(
      await screen.findByRole("button", {
        name: /When a device fails BitLocker is on/,
      })
    );
    await user.click(screen.getByRole("radio", { name: /Check only/ }));
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("checkbox", { name: /Pause for this policy/ })
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mockedAPI.setPolicy).toHaveBeenCalledTimes(1));
    expect(mockedAPI.setPolicy.mock.calls[0][0]).toBe(3);
    expect(mockedAPI.setPolicy.mock.calls[0][1].action).toBe("check");
  });

  it("warns when all automatic runs are switched off", async () => {
    mockedAPI.overview.mockResolvedValue({ ...overview, enabled: false });
    const { user } = renderAs("admin")(
      <PolicyAutomationCell policy={fixing} />
    );
    await user.click(
      await screen.findByRole("button", {
        name: /When a device fails BitLocker is on/,
      })
    );
    expect(
      screen.getByText(
        /Automatic script runs are switched off for all policies/
      )
    ).toBeVisible();
    expect(screen.getByText("Notifications → Automatic runs").tagName).toBe(
      "A"
    );
  });

  it("saves to the policy it was opened for, even if the row is handed another policy", async () => {
    const view = renderAs("admin")(<PolicyAutomationCell policy={notifying} />);
    await view.user.click(
      await screen.findByRole("button", { name: /Notify/ })
    );
    // The table re-sorted under the open dialog: this cell now belongs to another policy.
    view.rerender(<PolicyAutomationCell policy={fixing} />);
    expect(screen.getByText("Key protectors are ours")).toBeVisible();
    await view.user.click(screen.getByRole("radio", { name: /Check only/ }));
    await view.user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(mockedAPI.setPolicy).toHaveBeenCalledTimes(1));
    expect(mockedAPI.setPolicy.mock.calls[0][0]).toBe(2);
  });

  it("leaves things as they were on Cancel", async () => {
    const { user } = renderAs("admin")(
      <PolicyAutomationCell policy={notifying} />
    );
    await user.click(await screen.findByRole("button", { name: /Notify/ }));
    await user.click(screen.getByRole("radio", { name: /Check only/ }));
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(mockedAPI.setPolicy).not.toHaveBeenCalled();
    expect(screen.queryByRole("radio")).not.toBeInTheDocument();
  });
});
