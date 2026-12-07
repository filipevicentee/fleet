// CUSTOM: hostactions
import { act, screen, waitFor } from "@testing-library/react";
import React from "react";

import { IDropdownOption } from "interfaces/dropdownOption";
import { createCustomRenderer } from "test/test-utils";

import hostActionsAPI from "./hostActionsAPI";

import { addHostQuickActions, HostQuickActions, withHostQuickActions } from ".";

jest.mock("./hostActionsAPI");
const api = hostActionsAPI as jest.Mocked<typeof hostActionsAPI>;
// The dialog has its own tests (custom/ChangePassword); here only that it opens.
jest.mock("custom/ChangePassword", () => ({
  __esModule: true,
  default: ({ host, onExit }: { host: { id: number }; onExit: () => void }) => (
    <div data-testid="change-password-dialog">
      Change password of host {host.id}
      <button onClick={onExit}>Close it</button>
    </div>
  ),
}));

jest.mock("custom/EraseDevice", () => ({
  __esModule: true,
  default: ({ host, onExit }: { host: { id: number }; onExit: () => void }) => (
    <div data-testid="erase-dialog">
      Erase host {host.id}
      <button onClick={onExit}>Close erase</button>
    </div>
  ),
  EraseStatusTag: ({
    hostId,
    onClick,
  }: {
    hostId: number;
    onClick: () => void;
  }) => <button onClick={onClick}>erase marker of host {hostId}</button>,
}));

jest.mock("custom/LockDevice", () => ({
  __esModule: true,
  default: ({ host, onExit }: { host: { id: number }; onExit: () => void }) => (
    <div data-testid="lock-dialog">
      Lock host {host.id}
      <button onClick={onExit}>Close lock</button>
    </div>
  ),
  LockStatusTag: ({
    hostId,
    onClick,
  }: {
    hostId: number;
    onClick: () => void;
  }) => <button onClick={onClick}>lock marker of host {hostId}</button>,
}));

const fleetOptions = (...values: string[]): IDropdownOption[] =>
  values.map((value) => ({ label: value, value, disabled: false }));
const values = (options: IDropdownOption[]) => options.map((o) => o.value);

const render = createCustomRenderer({ withBackendMock: true });
const host = { id: 7, display_name: "PC-1", status: "online" };

describe("host quick actions", () => {
  beforeEach(() => jest.resetAllMocks());

  it("adds Restart and Shut down after Run script, on Macs and Windows PCs", () => {
    ["darwin", "windows"].forEach((platform) => {
      const options = fleetOptions("query", "runScript", "delete");
      addHostQuickActions(options, platform);
      expect(values(options).slice(0, 4)).toEqual([
        "query",
        "runScript",
        "customRestart",
        "customShutdown",
      ]);
      expect(values(options).slice(-1)).toEqual(["delete"]);
      expect(options[2].label).toBe("Restart");
      expect(options[3].label).toBe("Shut down");
      // Fleet builds the list anew on every render; a second call must not double them.
      const before = options.length;
      addHostQuickActions(options, platform);
      expect(options).toHaveLength(before);
    });
  });

  it("adds Change password after them, on Windows PCs only", () => {
    const windows = fleetOptions("query", "runScript", "delete");
    addHostQuickActions(windows, "windows");
    expect(values(windows)).toEqual([
      "query",
      "runScript",
      "customRestart",
      "customShutdown",
      "customChangePassword",
      "delete",
    ]);
    expect(windows[4].label).toBe("Change password");

    const mac = fleetOptions("query", "runScript", "delete");
    addHostQuickActions(mac, "darwin");
    expect(values(mac)).not.toContain("customChangePassword");

    // Greyed out where Fleet greys out Run script (say, scripts switched off).
    const off = fleetOptions("runScript");
    off[0].disabled = true;
    addHostQuickActions(off, "windows");
    expect(off.every((o) => o.disabled)).toBe(true);
  });

  it("adds Lock device and Erase device last, for admins on Windows PCs only", () => {
    const admin = fleetOptions("query", "runScript", "delete");
    addHostQuickActions(admin, "windows", true);
    expect(values(admin)).toEqual([
      "query",
      "runScript",
      "customRestart",
      "customShutdown",
      "customChangePassword",
      "customLockDevice",
      "customEraseDevice",
      "delete",
    ]);
    expect(admin[5].label).toBe("Lock device");
    expect(admin[6].label).toBe("Erase device");

    const maintainer = fleetOptions("query", "runScript", "delete");
    addHostQuickActions(maintainer, "windows", false);
    expect(values(maintainer)).not.toContain("customLockDevice");
    expect(values(maintainer)).not.toContain("customEraseDevice");
    const mac = fleetOptions("query", "runScript", "delete");
    addHostQuickActions(mac, "darwin", true);
    expect(values(mac)).not.toContain("customLockDevice");
    expect(values(mac)).not.toContain("customEraseDevice");
  });

  it("opens the Lock dialog from the dropdown and from the marker next to the name", async () => {
    const fleetHandler = jest.fn();
    const onChange = withHostQuickActions(fleetHandler);
    const { user } = render(
      <HostQuickActions host={{ ...host, platform: "windows" }} />
    );
    // The marker is there for Windows hosts (it shows itself only when there is a lock).
    expect(
      screen.getByRole("button", { name: "lock marker of host 7" })
    ).toBeVisible();
    act(() => onChange("customLockDevice"));
    expect(fleetHandler).not.toHaveBeenCalled();
    expect(await screen.findByTestId("lock-dialog")).toHaveTextContent(
      "Lock host 7"
    );
    await user.click(screen.getByRole("button", { name: "Close lock" }));
    expect(screen.queryByTestId("lock-dialog")).not.toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "lock marker of host 7" })
    );
    expect(await screen.findByTestId("lock-dialog")).toBeVisible();
  });

  it("shows one dialog at a time: the one asked for last", async () => {
    const onChange = withHostQuickActions(jest.fn());
    const { user } = render(
      <HostQuickActions host={{ ...host, platform: "windows" }} />
    );
    await user.click(
      screen.getByRole("button", { name: "erase marker of host 7" })
    );
    expect(await screen.findByTestId("erase-dialog")).toBeVisible();
    act(() => onChange("customLockDevice"));
    expect(await screen.findByTestId("lock-dialog")).toBeVisible();
    expect(screen.queryByTestId("erase-dialog")).not.toBeInTheDocument();
    // Closing it leaves nothing behind that was open before.
    await user.click(screen.getByRole("button", { name: "Close lock" }));
    expect(screen.queryByTestId("lock-dialog")).not.toBeInTheDocument();
    expect(screen.queryByTestId("erase-dialog")).not.toBeInTheDocument();
    act(() => onChange("customChangePassword"));
    expect(await screen.findByTestId("change-password-dialog")).toBeVisible();
    act(() => onChange("customEraseDevice"));
    expect(await screen.findByTestId("erase-dialog")).toBeVisible();
    expect(
      screen.queryByTestId("change-password-dialog")
    ).not.toBeInTheDocument();
  });

  it("opens the Erase dialog from the dropdown and from the marker next to the name", async () => {
    const fleetHandler = jest.fn();
    const onChange = withHostQuickActions(fleetHandler);
    const { user } = render(
      <HostQuickActions host={{ ...host, platform: "windows" }} />
    );
    // The marker is there for Windows hosts (it shows itself only when there is an erase).
    expect(
      screen.getByRole("button", { name: "erase marker of host 7" })
    ).toBeVisible();
    act(() => onChange("customEraseDevice"));
    expect(fleetHandler).not.toHaveBeenCalled();
    expect(await screen.findByTestId("erase-dialog")).toHaveTextContent(
      "Erase host 7"
    );
    await user.click(screen.getByRole("button", { name: "Close erase" }));
    expect(screen.queryByTestId("erase-dialog")).not.toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "erase marker of host 7" })
    );
    expect(await screen.findByTestId("erase-dialog")).toBeVisible();
  });

  it("has no erase marker on Macs, or on the end user's own page", () => {
    const first = render(
      <HostQuickActions host={{ ...host, platform: "darwin" }} />
    );
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    first.unmount();
    render(
      <HostQuickActions host={{ ...host, platform: "windows" }} deviceUser />
    );
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("opens the Change password dialog, and not on the end user's own page", async () => {
    const fleetHandler = jest.fn();
    const onChange = withHostQuickActions(fleetHandler);
    const { user, unmount } = render(<HostQuickActions host={host} />);
    act(() => onChange("customChangePassword"));
    expect(fleetHandler).not.toHaveBeenCalled();
    expect(
      await screen.findByTestId("change-password-dialog")
    ).toHaveTextContent("Change password of host 7");
    await user.click(screen.getByRole("button", { name: "Close it" }));
    expect(
      screen.queryByTestId("change-password-dialog")
    ).not.toBeInTheDocument();
    unmount();

    render(<HostQuickActions host={host} deviceUser />);
    act(() => onChange("customChangePassword"));
    expect(
      screen.queryByTestId("change-password-dialog")
    ).not.toBeInTheDocument();
  });

  it("adds nothing where Fleet does not offer Run script, or on other platforms", () => {
    // Observers, and devices whose agent cannot run scripts, get no Run script entry.
    const withoutRunScript = fleetOptions("query", "delete");
    addHostQuickActions(withoutRunScript, "windows");
    expect(values(withoutRunScript)).toEqual(["query", "delete"]);

    ["ubuntu", "ios", "android", "chrome", ""].forEach((platform) => {
      const options = fleetOptions("runScript");
      addHostQuickActions(options, platform);
      expect(values(options)).toEqual(["runScript"]);
    });
  });

  it("asks before restarting, and passes every other action on to Fleet", async () => {
    api.run.mockResolvedValue({
      host_id: 7,
      action: "restart",
      execution_id: "abc",
    });
    const fleetHandler = jest.fn();
    const onChange = withHostQuickActions(fleetHandler);
    const { user } = render(<HostQuickActions host={host} />);

    onChange("runScript");
    expect(fleetHandler).toHaveBeenCalledWith("runScript");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();

    act(() => onChange("customRestart"));
    expect(fleetHandler).toHaveBeenCalledTimes(1);
    // Nothing is sent until the confirmation is clicked.
    expect(await screen.findByText(/restarts one minute after/)).toBeVisible();
    expect(screen.getByText("PC-1")).toBeVisible();
    expect(screen.queryByText(/is offline/)).not.toBeInTheDocument();
    expect(api.run).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Restart" }));
    await waitFor(() => expect(api.run).toHaveBeenCalledWith(7, "restart"));
    await waitFor(() =>
      expect(
        screen.queryByText(/restarts one minute after/)
      ).not.toBeInTheDocument()
    );
  });

  it("can be cancelled, and warns that an offline device acts later", async () => {
    const onChange = withHostQuickActions(jest.fn());
    const { user } = render(
      <HostQuickActions host={{ ...host, status: "offline" }} />
    );
    act(() => onChange("customShutdown"));
    expect(
      await screen.findByText(/shuts down one minute after/)
    ).toBeVisible();
    expect(
      screen.getByText(/The shutdown happens the next time it connects/)
    ).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(
      screen.queryByText(/shuts down one minute after/)
    ).not.toBeInTheDocument();
    expect(api.run).not.toHaveBeenCalled();
  });

  it("keeps the dialog open and sends nothing twice when Fleet refuses", async () => {
    api.run.mockRejectedValue({
      data: { errors: [{ name: "base", reason: "Scripts are disabled" }] },
    });
    const onChange = withHostQuickActions(jest.fn());
    const { user } = render(<HostQuickActions host={host} />);
    act(() => onChange("customRestart"));
    await user.click(await screen.findByRole("button", { name: "Restart" }));
    await waitFor(() => expect(api.run).toHaveBeenCalledTimes(1));
    expect(screen.getByText(/restarts one minute after/)).toBeVisible();
  });

  it("does nothing on the end user's own My device page", () => {
    const onChange = withHostQuickActions(jest.fn());
    render(<HostQuickActions host={host} deviceUser />);
    act(() => onChange("customRestart"));
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
