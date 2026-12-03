// CUSTOM: automation
import { screen, waitFor, within } from "@testing-library/react";
import customNotificationsAPI, {
  ICustomScriptRun,
} from "custom/Notifications/customNotificationsAPI";
import React from "react";

import { IPolicy } from "interfaces/policy";
import policiesAPI from "services/entities/policies";
import { createCustomRenderer } from "test/test-utils";

import customAutomationAPI, {
  ICustomAutomationOverview,
} from "./customAutomationAPI";
import PolicyRuns, { automationDetail, PolicyOnFailure } from "./PolicyPage";

jest.mock("./customAutomationAPI", () => ({
  __esModule: true,
  ...jest.requireActual("./customAutomationAPI"),
  default: { overview: jest.fn(), setEnabled: jest.fn(), setPolicy: jest.fn() },
}));
jest.mock("custom/Notifications/customNotificationsAPI", () => ({
  __esModule: true,
  default: { runs: jest.fn() },
}));
jest.mock("services/entities/policies", () => ({
  __esModule: true,
  default: { reset: jest.fn() },
}));

const automationAPI = customAutomationAPI as jest.Mocked<
  typeof customAutomationAPI
>;
const notificationsAPI = customNotificationsAPI as jest.Mocked<
  typeof customNotificationsAPI
>;
const policies = policiesAPI as jest.Mocked<typeof policiesAPI>;

const BITLOCKER = "BitLocker: turn on and store the recovery key";
const overview: ICustomAutomationOverview = {
  enabled: true,
  policies: {
    "3": {
      policy_id: 3,
      action: "script",
      script_windows: "builtin:bitlocker",
      script_macos: "",
      attempts: 1,
      wait_minutes: 60,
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
  ],
};

const policy = (patch: Partial<IPolicy> = {}): IPolicy =>
  ({
    id: 3,
    name: "Recovery key is stored in Fleet (C:)",
    query: "SELECT 1;",
    description: "",
    resolution: "",
    platform: "windows",
    team_id: null,
    critical: false,
    ...patch,
  } as IPolicy);

const run = (
  id: number,
  patch: Partial<ICustomScriptRun>
): ICustomScriptRun => ({
  id,
  host_id: 4,
  host_name: "PC-1",
  host_exists: true,
  script_name: BITLOCKER,
  source: "policy",
  policy_id: 3,
  policy_name: "Recovery key is stored in Fleet (C:)",
  execution_id: `exec-${id}`,
  queued_at: "2026-12-02T15:36:52Z",
  finished_at: "2026-12-02T15:37:26Z",
  exit_code: 0,
  ...patch,
});

const renderAs = (role: "admin" | "observer") =>
  createCustomRenderer({
    withBackendMock: true,
    context: {
      app: {
        isGlobalAdmin: role === "admin",
        isGlobalObserver: role === "observer",
      },
    },
  });

beforeEach(() => {
  jest.resetAllMocks();
  automationAPI.overview.mockResolvedValue(overview);
  automationAPI.setPolicy.mockImplementation((id, settings) =>
    Promise.resolve({ automation: { policy_id: id, ...settings } })
  );
  notificationsAPI.runs.mockResolvedValue({ runs: [] });
  policies.reset.mockResolvedValue(undefined);
});

describe("automationDetail", () => {
  it("names the script and the wait, and nothing for policies that run none", () => {
    expect(automationDetail(overview.policies["3"], overview)).toBe(
      `${BITLOCKER} · wait 1 hour`
    );
    expect(automationDetail(undefined, overview)).toBe("");
    expect(
      automationDetail(
        { ...overview.policies["3"], action: "notify" },
        overview
      )
    ).toBe("");
    expect(
      automationDetail(
        { ...overview.policies["3"], script_windows: "saved:99" },
        overview
      )
    ).toBe("a script that no longer exists · wait 1 hour");
  });
});

describe("PolicyOnFailure", () => {
  it("shows the policy's setting and opens the dialog from the policy's own page", async () => {
    const { user } = renderAs("admin")(<PolicyOnFailure policy={policy()} />);

    expect(await screen.findByText("On failure")).toBeVisible();
    expect(screen.getByText(`${BITLOCKER} · wait 1 hour`)).toBeVisible();
    await user.click(screen.getByRole("button", { name: /Run script/ }));

    expect(await screen.findByText("When a device fails")).toBeVisible();
    expect(screen.getByRole("radio", { name: /Run a script/ })).toBeChecked();
    await user.click(screen.getByRole("radio", { name: /Check only/ }));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(automationAPI.setPolicy).toHaveBeenCalledWith(
        3,
        expect.objectContaining({ action: "check" })
      )
    );
  });

  it("is plain text for observers, and says Check only for a policy that was never set", async () => {
    renderAs("observer")(<PolicyOnFailure policy={policy({ id: 8 })} />);
    expect(await screen.findByText("Check only")).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("shows nothing for a policy of one fleet, or while the policy is loading", async () => {
    const { container } = renderAs("admin")(
      <>
        <PolicyOnFailure policy={policy({ team_id: 2 })} />
        <PolicyOnFailure />
      </>
    );
    await waitFor(() => expect(automationAPI.overview).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

describe("PolicyRuns", () => {
  const props = {
    currentAutomatedPolicies: [],
    canResetPolicy: true,
  };

  it("lists the scripts Fleet ran because a device failed this policy", async () => {
    notificationsAPI.runs.mockResolvedValue({
      runs: [
        run(2, {
          exit_code: 1,
          summary: "The TPM is present but not ready.",
          host_name: "PC-2",
          host_id: 5,
          queued_at: "2026-12-02T16:00:00Z",
          finished_at: "2026-12-02T16:00:30Z",
        }),
        run(1, { summary: "status: volume=FullyEncrypted protection=On" }),
      ],
    });
    renderAs("admin")(<PolicyRuns policy={policy()} {...props} />);

    expect(
      screen.getByRole("heading", { name: "Automation runs" })
    ).toBeVisible();
    expect(await screen.findByText("2 runs")).toBeVisible();
    expect(notificationsAPI.runs).toHaveBeenCalledWith(3);
    const failed = screen.getByText("PC-2").closest("tr") as HTMLElement;
    expect(within(failed).getByText("Failed (exit code 1)")).toBeVisible();
    expect(
      within(failed).getByText("The TPM is present but not ready.")
    ).toBeVisible();
    const ran = screen.getByText("PC-1").closest("tr") as HTMLElement;
    expect(within(ran).getByText("Ran")).toBeVisible();
    expect(within(ran).getByText(BITLOCKER)).toBeVisible();
    // Newest first.
    const rows = screen.getAllByRole("row").map((r) => r.textContent ?? "");
    expect(rows.findIndex((t) => t.includes("PC-2"))).toBeLessThan(
      rows.findIndex((t) => t.includes("PC-1"))
    );
    // Who started them goes without saying on the policy's own page.
    expect(screen.queryByText("Started by")).not.toBeInTheDocument();
  });

  it("says what would appear, depending on what the policy is set to do", async () => {
    const first = renderAs("admin")(
      <PolicyRuns policy={policy()} {...props} />
    );
    expect(
      await screen.findByText(/because a device fails this policy appears here/)
    ).toBeVisible();
    first.unmount();

    renderAs("admin")(<PolicyRuns policy={policy({ id: 8 })} {...props} />);
    expect(await screen.findByText(/is not set to run a script/)).toBeVisible();
  });

  it("keeps Fleet's Reset policy, for those who may", async () => {
    const { user, unmount } = renderAs("admin")(
      <PolicyRuns policy={policy()} {...props} />
    );
    await user.click(screen.getByRole("button", { name: /Reset policy/ }));
    expect(
      await screen.findByText(/will clear pass\/fail results for all hosts/)
    ).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Reset" }));
    await waitFor(() => expect(policies.reset).toHaveBeenCalledWith(3));
    await waitFor(() =>
      expect(
        screen.queryByText(/will clear pass\/fail results/)
      ).not.toBeInTheDocument()
    );
    unmount();

    renderAs("observer")(
      <PolicyRuns policy={policy()} {...props} canResetPolicy={false} />
    );
    expect(
      screen.queryByRole("button", { name: /Reset policy/ })
    ).not.toBeInTheDocument();
  });

  it("says so when the runs cannot be loaded", async () => {
    notificationsAPI.runs.mockRejectedValue(new Error("boom"));
    renderAs("admin")(<PolicyRuns policy={policy()} {...props} />);
    expect(
      await screen.findByText("Could not load automation runs.")
    ).toBeVisible();
  });
});
