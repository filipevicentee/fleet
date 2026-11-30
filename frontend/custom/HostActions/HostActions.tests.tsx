// CUSTOM: hostactions
import { act, screen, waitFor } from "@testing-library/react";
import React from "react";

import { IDropdownOption } from "interfaces/dropdownOption";
import { createCustomRenderer } from "test/test-utils";

import hostActionsAPI from "./hostActionsAPI";

import { addHostQuickActions, HostQuickActions, withHostQuickActions } from ".";

jest.mock("./hostActionsAPI");
const api = hostActionsAPI as jest.Mocked<typeof hostActionsAPI>;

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
      expect(values(options)).toEqual([
        "query",
        "runScript",
        "customRestart",
        "customShutdown",
        "delete",
      ]);
      expect(options[2].label).toBe("Restart");
      expect(options[3].label).toBe("Shut down");
      // Fleet builds the list anew on every render; a second call must not double them.
      addHostQuickActions(options, platform);
      expect(options).toHaveLength(5);
    });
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
