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
  entry(7, {
    type: "password_changed",
    host_id: 7,
    host_name: "PC-7",
    actor: "it@example.com",
    detail: "Account maria · a new password must be chosen at the next sign-in",
    needs_attention: false,
    open: false,
  }),
  entry(9, {
    type: "erase_requested",
    host_id: 7,
    host_name: "PC-7",
    actor: "it@example.com",
    needs_attention: false,
    open: false,
  }),
  entry(10, {
    type: "erase_started",
    host_id: 7,
    host_name: "PC-7",
    needs_attention: false,
    open: false,
  }),
  entry(11, {
    type: "erase_unconfirmed",
    host_id: 9,
    host_name: "PC-9",
    detail:
      "This device had picked an erase up and never answered. It has now enrolled afresh.",
    needs_attention: false,
    open: false,
  }),
  entry(8, {
    type: "password_shown",
    host_id: 7,
    host_name: "PC-7",
    actor: "it@example.com",
    detail: "Account maria",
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
    expect(row("Password changed")).toHaveTextContent(
      "it@example.com changed the password of an account on PC-7"
    );
    expect(row("Password changed")).toHaveTextContent("Account maria");
    expect(row("Erase requested")).toHaveTextContent(
      "it@example.com asked for PC-7 to be erased"
    );
    expect(row("Erase started")).toHaveTextContent(
      "PC-7 accepted the erase and is erasing itself"
    );
    expect(row("Erase not confirmed")).toHaveTextContent(
      "PC-9 picked up an erase and was set up again"
    );
    expect(row("Password shown")).toHaveTextContent(
      "it@example.com showed the new password of an account on PC-7"
    );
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

  it("shows the newest entry first", async () => {
    mockedAPI.list.mockResolvedValue({
      notifications: [
        entry(11, { host_name: "PC-NEW", created_at: "2026-12-02T12:00:00Z" }),
        entry(10, { host_name: "PC-OLD", created_at: "2026-12-01T12:00:00Z" }),
      ],
      open_count: 2,
    });
    renderAs("admin")(page());
    await screen.findByText("PC-NEW");
    const rows = screen.getAllByRole("row").map((r) => r.textContent ?? "");
    expect(rows.findIndex((t) => t.includes("PC-NEW"))).toBeLessThan(
      rows.findIndex((t) => t.includes("PC-OLD"))
    );
  });

  it("keeps an erase whose answer was unclear in front of IT until someone has looked", async () => {
    mockedAPI.list.mockResolvedValue({
      notifications: [
        entry(12, {
          type: "erase_unclear",
          host_id: 10,
          host_name: "PC-10",
          detail:
            "The device ran the erase script and did not say whether the erase was started. It may be erasing itself.",
        }),
      ],
      open_count: 1,
    });
    renderAs("admin")(page());
    const row = (await screen.findByText("Erase answer unclear")).closest("tr");
    expect(row).toHaveTextContent(
      "PC-10 did not say whether it started erasing itself"
    );
    expect(row).toHaveTextContent("It may be erasing itself.");
    expect(
      screen.getByRole("button", {
        name: "Mark as done: Erase answer unclear, PC-10",
      })
    ).toBeVisible();
  });

  it("says what became of a lock: asked for, done, unlocked, and what needs someone", async () => {
    mockedAPI.list.mockResolvedValue({
      notifications: [
        entry(20, {
          type: "lock_requested",
          host_id: 10,
          host_name: "PC-10",
          actor: "it@example.com",
          needs_attention: false,
          open: false,
        }),
        entry(21, {
          type: "lock_done",
          host_id: 10,
          host_name: "PC-10",
          actor: "it@example.com",
          detail:
            "The device took the TPM key off its drive and restarts into the BitLocker recovery screen.",
          needs_attention: false,
          open: false,
        }),
        entry(22, {
          type: "lock_lifted",
          host_id: 10,
          host_name: "PC-10",
          detail:
            "The device was unlocked with its recovery key and reported to Fleet again.",
          needs_attention: false,
          open: false,
        }),
        entry(23, {
          type: "lock_failed",
          host_id: 11,
          host_name: "PC-11",
          detail: "BitLocker protection is off on drive C:",
        }),
        entry(24, {
          type: "lock_unclear",
          host_id: 12,
          host_name: "PC-12",
          detail: "The device ran the lock and did not say.",
        }),
        entry(25, {
          type: "lock_not_restarted",
          host_id: 13,
          host_name: "PC-13",
          detail: "Fleet has asked it to restart again.",
        }),
        entry(26, {
          type: "lock_key_kept",
          host_id: 14,
          host_name: "PC-14",
          detail: "Someone has read this key.",
        }),
      ],
      open_count: 4,
    });
    renderAs("admin")(page());
    const row = (text: string) => screen.getByText(text).closest("tr");
    await screen.findByText("Lock requested");
    expect(row("Lock requested")).toHaveTextContent(
      "it@example.com asked for PC-10 to be locked"
    );
    expect(row("Device locked")).toHaveTextContent(
      "PC-10 locked itself and asks for its recovery key"
    );
    expect(row("Device unlocked")).toHaveTextContent(
      "PC-10 starts by itself again"
    );
    expect(row("Lock did not happen")).toHaveTextContent(
      "PC-11 was not locked"
    );
    expect(row("Lock did not happen")).toHaveTextContent(
      "BitLocker protection is off on drive C:"
    );
    expect(row("Lock answer unclear")).toHaveTextContent(
      "PC-12 did not say whether it locked itself"
    );
    expect(row("Locked, not restarted")).toHaveTextContent(
      "PC-13 was locked but has not restarted"
    );
    expect(row("Key not replaced")).toHaveTextContent(
      "PC-14 was unlocked, and its recovery key was not replaced"
    );
    expect(row("Key not replaced")).toHaveTextContent(
      "Someone has read this key."
    );
    expect(
      screen.getByRole("button", {
        name: "Mark as done: Lock did not happen, PC-11",
      })
    ).toBeVisible();
  });

  it("records who dismissed an erase that did not go through, with nothing to do", async () => {
    mockedAPI.list.mockResolvedValue({
      notifications: [
        entry(13, {
          type: "erase_dismissed",
          host_id: 10,
          host_name: "PC-10",
          actor: "it@example.com",
          detail:
            '"Erase did not go through" was dismissed for this device. It had accepted an erase on 2026-12-04 11:48 UTC and went on reporting to Fleet.',
          needs_attention: false,
          open: false,
        }),
      ],
      open_count: 0,
    });
    renderAs("admin")(page());
    const row = (await screen.findByText("Erase dismissed")).closest("tr");
    expect(row).toHaveTextContent(
      'it@example.com dismissed "Erase did not go through" for PC-10'
    );
    expect(
      screen.queryByRole("button", { name: /Mark as done/ })
    ).not.toBeInTheDocument();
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
