// CUSTOM: notifications
import { screen, waitFor } from "@testing-library/react";
import customAutomationAPI from "custom/PolicyAutomation/customAutomationAPI";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import customNotificationsAPI, {
  ICustomNotification,
  ICustomScriptRun,
} from "./customNotificationsAPI";
import { customNavName } from "./NavBadge";
import NotificationsPage, {
  runResult,
  runStartedBy,
} from "./NotificationsPage";

jest.mock("./customNotificationsAPI");
jest.mock("custom/PolicyAutomation/customAutomationAPI");

const mockedAPI = customNotificationsAPI as jest.Mocked<
  typeof customNotificationsAPI
>;
const mockedAutomation = customAutomationAPI as jest.Mocked<
  typeof customAutomationAPI
>;

const entry = (
  id: number,
  patch: Partial<ICustomNotification>
): ICustomNotification => ({
  id,
  type: "policy_failed",
  host_id: 7,
  host_name: "PC-7",
  host_exists: true,
  created_at: "2026-12-01T10:00:00Z",
  needs_attention: true,
  open: true,
  ...patch,
});

const open: ICustomNotification[] = [
  entry(1, { policy_id: 3, policy_name: "Key protectors are ours" }),
  entry(2, {
    type: "fix_did_not_help",
    policy_name: "BitLocker is on",
    script_name: "BitLocker: turn on and store the recovery key",
    detail: "The script ran once and the device still fails.",
  }),
  entry(3, {
    type: "script_failed",
    script_name: "fix.ps1",
    detail: "The TPM is not ready.",
  }),
  entry(4, {
    type: "check_not_answering",
    policy_name: "Screen lock",
    host_id: 9,
    host_name: "PC-9",
    host_exists: false,
  }),
];

const info: ICustomNotification[] = [
  entry(5, {
    type: "recovery_key_shown",
    actor: "ana@indiecampers.com",
    detail: "Key ID {AAAAAAAA-1111-2222-3333-444444444444}",
    needs_attention: false,
    open: false,
  }),
  entry(6, {
    type: "new_device",
    host_id: 12,
    host_name: "PC-12",
    detail: "Group: Office devices",
    needs_attention: false,
    open: false,
  }),
];

const run = (
  id: number,
  patch: Partial<ICustomScriptRun>
): ICustomScriptRun => ({
  id,
  host_id: 7,
  host_name: "PC-7",
  host_exists: true,
  script_name: "fix.ps1",
  source: "policy",
  policy_name: "BitLocker is on",
  execution_id: `e${id}`,
  queued_at: "2026-12-01T10:00:00Z",
  finished_at: "2026-12-01T10:01:00Z",
  exit_code: 0,
  ...patch,
});

const overview = { enabled: true, policies: {}, scripts: [] };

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

const router = { push: jest.fn() } as any; // eslint-disable-line @typescript-eslint/no-explicit-any
const page = (pathname = "/notifications") => (
  <NotificationsPage router={router} location={{ pathname }} />
);

describe("NotificationsPage", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.list.mockImplementation((show) =>
      Promise.resolve({
        notifications: show === "info" ? info : open,
        open_count: 4,
      })
    );
    mockedAPI.count.mockResolvedValue({ open: 4 });
    mockedAPI.done.mockResolvedValue({});
    mockedAPI.runs.mockResolvedValue({ runs: [] });
    mockedAutomation.overview.mockResolvedValue(overview);
  });

  it("says in a sentence what happened, for each kind that needs attention", async () => {
    renderAs("admin")(page());

    expect(await screen.findByText("Policy failed")).toBeVisible();
    expect(mockedAPI.list).toHaveBeenCalledWith("attention");
    const row = (text: string) => screen.getByText(text).closest("tr");
    expect(row("Policy failed")).toHaveTextContent(
      "PC-7 fails Key protectors are ours"
    );
    expect(row("Fix did not help")).toHaveTextContent(
      "PC-7 still fails BitLocker is on after BitLocker: turn on and store the recovery key ran"
    );
    expect(row("Fix did not help")).toHaveTextContent(
      "The script ran once and the device still fails."
    );
    expect(row("Script failed")).toHaveTextContent("fix.ps1 failed on PC-7");
    expect(row("Script failed")).toHaveTextContent("The TPM is not ready.");
    expect(row("Check not answering")).toHaveTextContent(
      "PC-9 has given no answer for Screen lock for a day"
    );
    // A device that still exists is a link to its page; a deleted one is only its name.
    // (Without a router around it, react-router's Link has no address to check.)
    expect(screen.getAllByText("PC-7")[0].tagName).toBe("A");
    expect(screen.getByText("PC-9").tagName).toBe("SPAN");
  });

  it("marks an entry as done", async () => {
    const { user } = renderAs("maintainer")(page());
    await user.click(
      await screen.findByRole("button", {
        name: "Mark as done: Script failed, PC-7",
      })
    );
    await waitFor(() => expect(mockedAPI.done).toHaveBeenCalledWith(3));
    // The list is read again.
    await waitFor(() =>
      expect(mockedAPI.list.mock.calls.length).toBeGreaterThan(1)
    );
  });

  it("gives observers the list without the Done buttons", async () => {
    renderAs("observer")(page());
    await screen.findByText("Policy failed");
    expect(
      screen.queryByRole("button", { name: /Mark as done/ })
    ).not.toBeInTheDocument();
    expect(screen.getAllByText("Open")).toHaveLength(4);
  });

  it("lists what is only a record, without anything to close", async () => {
    const { user } = renderAs("admin")(page());
    await screen.findByText("Policy failed");
    await user.click(screen.getByRole("combobox", { name: "Show" }));
    await user.click(await screen.findByText("Information"));

    expect(await screen.findByText("Recovery key shown")).toBeVisible();
    expect(mockedAPI.list).toHaveBeenLastCalledWith("info");
    const row = (text: string) => screen.getByText(text).closest("tr");
    expect(row("Recovery key shown")).toHaveTextContent(
      "ana@indiecampers.com showed the recovery key of PC-7"
    );
    expect(row("New device added")).toHaveTextContent("PC-12 was added");
    expect(row("New device added")).toHaveTextContent("Group: Office devices");
    expect(
      screen.queryByRole("button", { name: /Mark as done/ })
    ).not.toBeInTheDocument();
  });

  it("says how a closed entry was closed", async () => {
    mockedAPI.list.mockResolvedValue({
      notifications: [
        entry(1, {
          open: false,
          closed_at: "2026-12-01T11:00:00Z",
          closed_by: "resolved",
          policy_name: "A",
        }),
        entry(2, {
          open: false,
          closed_at: "2026-12-01T11:00:00Z",
          closed_by: "filipe@indiecampers.com",
          policy_name: "B",
        }),
      ],
      open_count: 0,
    });
    renderAs("admin")(page());
    expect(await screen.findByText(/^Resolved/)).toBeVisible();
    expect(screen.getByText(/Done by filipe@indiecampers.com/)).toBeVisible();
  });

  it("keeps the filter when the list cannot be loaded", async () => {
    mockedAPI.list.mockRejectedValue(new Error("down"));
    renderAs("admin")(page());
    expect(
      await screen.findByText(/The notifications could not be loaded/)
    ).toBeVisible();
    expect(screen.getByRole("combobox", { name: "Show" })).toBeInTheDocument();
  });

  it("says so when nothing needs attention", async () => {
    mockedAPI.list.mockResolvedValue({ notifications: [], open_count: 0 });
    renderAs("admin")(page());
    expect(await screen.findByText("Nothing needs attention")).toBeVisible();
  });

  it("switches between its two tabs through the address", async () => {
    const { user } = renderAs("admin")(page());
    await screen.findByText("Policy failed");
    await user.click(screen.getByRole("tab", { name: "Automatic runs" }));
    expect(router.push).toHaveBeenCalledWith("/notifications/runs");
  });

  it("lists the runs and what became of them", async () => {
    mockedAPI.runs.mockResolvedValue({
      runs: [
        run(1, {}),
        run(2, { exit_code: 1, summary: "The TPM is not ready." }),
        run(3, { finished_at: undefined, exit_code: null }),
        run(4, {
          source: "system",
          script_name: "BitLocker: confirm the stored recovery key",
          policy_name: undefined,
        }),
        run(5, {
          source: "user",
          user_email: "filipe@indiecampers.com",
          exit_code: null,
        }),
      ],
    });
    renderAs("observer")(page("/notifications/runs"));

    expect(await screen.findByText("Failed (exit code 1)")).toBeVisible();
    expect(screen.getByText("The TPM is not ready.")).toBeVisible();
    expect(screen.getByText("Waiting for the device")).toBeVisible();
    expect(screen.getByText("Canceled")).toBeVisible();
    expect(screen.getByText("Fleet, as a follow-up")).toBeVisible();
    expect(screen.getByText("filipe@indiecampers.com")).toBeVisible();
    expect(screen.getAllByText("Policy: BitLocker is on")).toHaveLength(3);
    // Observers see the switch but cannot use it.
    expect(
      screen.getByRole("switch", { name: "Automatic script runs" })
    ).toBeDisabled();
  });

  it("switches all automatic runs off and on", async () => {
    mockedAutomation.setEnabled.mockResolvedValue({
      ...overview,
      enabled: false,
    });
    const { user } = renderAs("admin")(page("/notifications/runs"));
    expect(
      await screen.findByText("Automatic script runs are on")
    ).toBeVisible();
    await user.click(
      screen.getByRole("switch", { name: "Automatic script runs" })
    );
    await waitFor(() =>
      expect(mockedAutomation.setEnabled).toHaveBeenCalledWith(false)
    );
    expect(
      await screen.findByText("Automatic script runs are off")
    ).toBeVisible();
  });
});

describe("runResult and runStartedBy", () => {
  it("put a run into words", () => {
    expect(runResult(run(1, {}))).toBe("Ran");
    expect(runResult(run(1, { exit_code: -1 }))).toBe("Failed (exit code -1)");
    expect(runStartedBy(run(1, { policy_name: "" }))).toBe(
      "Policy: deleted policy"
    );
  });
});

describe("customNavName", () => {
  beforeEach(() => jest.resetAllMocks());

  it("leaves every other entry of the top menu as it is", () => {
    expect(customNavName("Hosts")).toBe("Hosts");
    expect(mockedAPI.count).not.toHaveBeenCalled();
  });

  it("shows the number of open notifications next to ours", async () => {
    mockedAPI.count.mockResolvedValue({ open: 3 });
    createCustomRenderer({ withBackendMock: true })(
      <>{customNavName("Notifications")}</>
    );
    expect(screen.getByText("Notifications")).toBeVisible();
    // The number for the eye, the words for a screen reader.
    expect(await screen.findByText("3 open")).toBeInTheDocument();
    expect(screen.getByText("3")).toBeVisible();
  });

  it("shows no number when nothing is open, or when it cannot be read", async () => {
    mockedAPI.count.mockResolvedValue({ open: 0 });
    const first = createCustomRenderer({ withBackendMock: true })(
      <>{customNavName("Notifications")}</>
    );
    await waitFor(() => expect(mockedAPI.count).toHaveBeenCalledTimes(1));
    expect(screen.queryByText(/open$/)).not.toBeInTheDocument();
    first.unmount();

    mockedAPI.count.mockRejectedValue(new Error("down"));
    createCustomRenderer({ withBackendMock: true })(
      <>{customNavName("Notifications")}</>
    );
    await waitFor(() => expect(mockedAPI.count).toHaveBeenCalledTimes(2));
    expect(screen.getByText("Notifications")).toBeVisible();
    expect(screen.queryByText(/open$/)).not.toBeInTheDocument();
  });

  it("caps a very large number", async () => {
    mockedAPI.count.mockResolvedValue({ open: 250 });
    createCustomRenderer({ withBackendMock: true })(
      <>{customNavName("Notifications")}</>
    );
    expect(await screen.findByText("250 open")).toBeInTheDocument();
    expect(screen.getByText("99+")).toBeVisible();
  });
});
