// CUSTOM: recoverykeys
import { act, screen, waitFor } from "@testing-library/react";
import customLockAPI from "custom/LockDevice/customLockAPI";
import React from "react";

import { createCustomRenderer } from "test/test-utils";
import { stringToClipboard } from "utilities/copy_text";

import customRecoveryKeyAPI, {
  ICustomRecoveryKeyReveal,
  ICustomRecoveryKeyStatus,
} from "./customRecoveryKeyAPI";
import RecoveryKeyArchivePage from "./RecoveryKeyArchivePage";
import RecoveryKeyCard, { AUTO_HIDE_MS } from "./RecoveryKeyCard";

jest.mock("./customRecoveryKeyAPI");
jest.mock("utilities/copy_text");
jest.mock("custom/LockDevice/customLockAPI", () => ({
  __esModule: true,
  ...jest.requireActual("custom/LockDevice/customLockAPI"),
  default: { status: jest.fn(), lock: jest.fn(), cancel: jest.fn() },
}));
const mockedLockAPI = customLockAPI as jest.Mocked<typeof customLockAPI>;
const noLock = {
  host_id: 7,
  supported: true,
  can_lock: true,
  name: "PC-1",
  latest: null,
};

const mockedAPI = customRecoveryKeyAPI as jest.Mocked<
  typeof customRecoveryKeyAPI
>;
const mockedCopy = stringToClipboard as jest.Mock;

const KEY = "111111-222222-333333-444444-555555-666666-777777-888888";
const NEW_KEY = "999999-888888-777777-666666-555555-444444-333333-222222";
const KEY_ID = "{AAAAAAAA-1111-2222-3333-444444444444}";
const NEW_KEY_ID = "{BBBBBBBB-1111-2222-3333-444444444444}";
const host = { id: 7, platform: "windows" };
const info = {
  recovery_key_id: KEY_ID,
  volume: "C:",
  stored_at: "2026-11-23T12:00:00Z",
  confirmed: true,
};
const newInfo = { ...info, recovery_key_id: NEW_KEY_ID, confirmed: false };
const status: ICustomRecoveryKeyStatus = {
  host_id: 7,
  configured: true,
  keys: [info],
  busy: false,
};
const noKey: ICustomRecoveryKeyStatus = { ...status, keys: [] };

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

describe("RecoveryKeyCard", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.getStatus.mockResolvedValue(status);
    mockedAPI.reveal.mockResolvedValue({
      host_id: 7,
      keys: [{ ...info, recovery_password: KEY }],
    });
    mockedAPI.run.mockResolvedValue({ execution_id: "e1" });
    mockedCopy.mockResolvedValue(undefined);
    mockedLockAPI.status.mockResolvedValue(noLock);
  });

  it("renders nothing for a host that isn't Windows", () => {
    const { container } = renderAs("admin")(
      <RecoveryKeyCard host={{ id: 7, platform: "darwin" }} />
    );
    expect(container).toBeEmptyDOMElement();
    expect(mockedAPI.getStatus).not.toHaveBeenCalled();
  });

  it("shows the key blurred as a placeholder, without fetching the real key", async () => {
    renderAs("admin")(<RecoveryKeyCard host={host} />);

    expect(await screen.findByText(KEY_ID)).toBeVisible();
    const value = screen.getByTestId("recovery-key-value");
    expect(value).toHaveStyle({ filter: "blur(5px)" });
    expect(value).not.toHaveTextContent(KEY);
    expect(screen.getByText("Never")).toBeVisible();
    expect(mockedAPI.reveal).not.toHaveBeenCalled();
  });

  it("has no buttons for observers", async () => {
    renderAs("observer")(<RecoveryKeyCard host={host} />);
    await screen.findByText(KEY_ID);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByText(/Recovery key archive/)).not.toBeInTheDocument();
  });

  it("shows the key on Show key and hides it again on Hide key", async () => {
    const { user } = renderAs("maintainer")(<RecoveryKeyCard host={host} />);
    await user.click(await screen.findByRole("button", { name: /Show key/ }));

    const value = await screen.findByText(KEY);
    expect(value).not.toHaveStyle({ filter: "blur(5px)" });
    expect(mockedAPI.reveal).toHaveBeenCalledTimes(1);
    expect(mockedAPI.reveal).toHaveBeenCalledWith(7);

    await user.click(screen.getByRole("button", { name: /Hide key/ }));
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();
    expect(screen.getByTestId("recovery-key-value")).toHaveStyle({
      filter: "blur(5px)",
    });
  });

  it("hides a shown key by itself after a while", async () => {
    jest.useFakeTimers();
    try {
      const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);
      // user-event must drive the fake clock itself, or its internal delays never elapse.
      const fakeUser = user.setup({ advanceTimers: jest.advanceTimersByTime });
      await fakeUser.click(
        await screen.findByRole("button", { name: /Show key/ })
      );
      expect(await screen.findByText(KEY)).toBeVisible();

      act(() => {
        jest.advanceTimersByTime(AUTO_HIDE_MS + 1);
      });
      expect(screen.queryByText(KEY)).not.toBeInTheDocument();
    } finally {
      jest.useRealTimers();
    }
  });

  it("copies the key without showing it", async () => {
    const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);
    await user.click(await screen.findByRole("button", { name: /Copy key/ }));

    await waitFor(() => expect(mockedCopy).toHaveBeenCalledWith(KEY));
    expect(mockedAPI.reveal).toHaveBeenCalledTimes(1);
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();
  });

  it("shows nothing when the server refuses to reveal the key", async () => {
    mockedAPI.reveal.mockRejectedValue(new Error("forbidden"));
    const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);
    await user.click(await screen.findByRole("button", { name: /Show key/ }));

    await waitFor(() => expect(mockedAPI.reveal).toHaveBeenCalled());
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();
    expect(mockedCopy).not.toHaveBeenCalled();
  });

  it("shows both keys, each with its ID, while a key is being replaced", async () => {
    mockedAPI.getStatus.mockResolvedValue({
      ...status,
      keys: [info, newInfo],
      busy: true,
    });
    mockedAPI.reveal.mockResolvedValue({
      host_id: 7,
      keys: [
        { ...info, recovery_password: KEY },
        { ...newInfo, recovery_password: NEW_KEY },
      ],
    });
    const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);

    expect(await screen.findByText(NEW_KEY_ID)).toBeVisible();
    expect(screen.getByText(KEY_ID)).toBeVisible();
    expect(screen.getByText(/both open the disk/)).toBeVisible();
    expect(screen.getByText(/waiting for the device to confirm/)).toBeVisible();
    // Which of two keys would "Copy key" copy? It is left out.
    expect(
      screen.queryByRole("button", { name: /Copy key/ })
    ).not.toBeInTheDocument();
    // No second replacement on top of one that is under way.
    expect(screen.getByRole("button", { name: "Replace key" })).toBeDisabled();

    await user.click(screen.getByRole("button", { name: /Show key/ }));
    expect(await screen.findByText(KEY)).toBeVisible();
    expect(screen.getByText(NEW_KEY)).toBeVisible();
  });

  it("replaces the key only after asking", async () => {
    const { user } = renderAs("maintainer")(<RecoveryKeyCard host={host} />);
    await user.click(
      await screen.findByRole("button", { name: "Replace key" })
    );
    expect(
      screen.getByText(/current key keeps working until Fleet has the new one/)
    ).toBeVisible();
    expect(mockedAPI.run).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(mockedAPI.run).not.toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Replace key" }));
    const buttons = screen.getAllByRole("button", { name: "Replace key" });
    await user.click(buttons[buttons.length - 1]);
    await waitFor(() => expect(mockedAPI.run).toHaveBeenCalledWith(7, true));
    expect(mockedAPI.run).toHaveBeenCalledTimes(1);
  });

  it("does not offer to replace the key of a device that is being locked or is locked", async () => {
    const lock = {
      id: 3,
      status: "pending" as const,
      requested_by: "it@example.com",
      requested_at: "2026-12-07T10:00:00Z",
    };
    mockedLockAPI.status.mockResolvedValue({ ...noLock, latest: lock });
    const first = renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/Not while this device is being locked/)
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Replace key" })).toBeDisabled();
    // The key itself stays readable: it is what opens the device.
    expect(screen.getByRole("button", { name: /Show key/ })).toBeEnabled();
    first.unmount();

    mockedLockAPI.status.mockResolvedValue({
      ...noLock,
      latest: {
        ...lock,
        status: "locked" as const,
        locked_at: "2026-12-07T10:00:30Z",
      },
    });
    const second = renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/Not while this device is being locked/)
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Replace key" })).toBeDisabled();
    second.unmount();

    // Unlocked again: as before.
    mockedLockAPI.status.mockResolvedValue({
      ...noLock,
      latest: {
        ...lock,
        status: "locked" as const,
        locked_at: "2026-12-07T10:00:30Z",
        unlocked_at: "2026-12-07T11:00:00Z",
      },
    });
    renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/Do this after the key was used/)
    ).toBeVisible();
    await waitFor(() =>
      expect(screen.getByRole("button", { name: "Replace key" })).toBeEnabled()
    );
  });

  it("offers to store a key when Fleet holds none", async () => {
    mockedAPI.getStatus.mockResolvedValue(noKey);
    const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/Fleet holds no recovery key for this device/)
    ).toBeVisible();
    // The case that looks like a bug: the device is encrypted, yet no key is here.
    expect(
      screen.getByText(/deleted from Fleet and added again/)
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: /Show key/ })
    ).not.toBeInTheDocument();

    await user.click(
      screen.getByRole("button", {
        name: "Turn on BitLocker and store the key",
      })
    );
    await waitFor(() => expect(mockedAPI.run).toHaveBeenCalledWith(7, false));
  });

  it("says so while the script is on its way, and offers nothing to observers", async () => {
    mockedAPI.getStatus.mockResolvedValue({ ...noKey, busy: true });
    renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/script is on its way to this device/)
    ).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("has no button to store a key for observers", async () => {
    mockedAPI.getStatus.mockResolvedValue(noKey);
    renderAs("observer")(<RecoveryKeyCard host={host} />);
    await screen.findByText(/Fleet holds no recovery key/);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("has no buttons when the server has no escrow key", async () => {
    mockedAPI.getStatus.mockResolvedValue({ ...status, configured: false });
    renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(await screen.findByText(/has no escrow key/)).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();

    mockedAPI.getStatus.mockResolvedValue({ ...noKey, configured: false });
    renderAs("admin")(
      <RecoveryKeyCard host={{ id: 8, platform: "windows" }} />
    );
    expect(await screen.findByText(/cannot store recovery keys/)).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("drops a shown key when the key Fleet holds is no longer that one", async () => {
    // Someone else replaced the key between this page loading and the click: the status
    // that is read again after the reveal names another key.
    mockedAPI.getStatus
      .mockResolvedValueOnce(status)
      .mockResolvedValue({ ...status, keys: [newInfo] });
    const { user } = renderAs("admin")(<RecoveryKeyCard host={host} />);
    await user.click(await screen.findByRole("button", { name: /Show key/ }));

    expect(await screen.findByText(NEW_KEY_ID)).toBeVisible();
    await waitFor(() =>
      expect(screen.queryByText(KEY)).not.toBeInTheDocument()
    );
    // "Show key" again, not "Hide key" over a key that is not on screen.
    expect(screen.getByRole("button", { name: /Show key/ })).toBeVisible();
  });

  it("drops an answer that arrives after the card moved on to another device", async () => {
    let answer: (value: ICustomRecoveryKeyReveal) => void = () => undefined;
    mockedAPI.reveal.mockReturnValue(
      new Promise<ICustomRecoveryKeyReveal>((resolve) => {
        answer = resolve;
      })
    );
    const view = renderAs("admin")(<RecoveryKeyCard host={host} />);
    await view.user.click(
      await screen.findByRole("button", { name: /Show key/ })
    );
    // The host page reuses the card for the next device.
    view.rerender(<RecoveryKeyCard host={{ id: 8, platform: "windows" }} />);
    await waitFor(() => expect(mockedAPI.getStatus).toHaveBeenCalledWith(8));
    await act(async () => {
      answer({ host_id: 7, keys: [{ ...info, recovery_password: KEY }] });
    });
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Show key/ })).toBeVisible();
  });

  it("does not read the blurred stand-in digits to a screen reader", async () => {
    renderAs("observer")(<RecoveryKeyCard host={host} />);
    await screen.findByText(KEY_ID);
    expect(screen.getByTestId("recovery-key-value")).toHaveAttribute(
      "aria-hidden",
      "true"
    );
    expect(screen.getByText("Hidden")).toBeInTheDocument();
  });

  it("shows who last viewed the key", async () => {
    mockedAPI.getStatus.mockResolvedValue({
      ...status,
      last_viewed_at: "2026-11-23T13:00:00Z",
      last_viewed_by: "ana@indiecampers.com",
    });
    renderAs("observer")(<RecoveryKeyCard host={host} />);
    expect(await screen.findByText(/by ana@indiecampers.com/)).toBeVisible();
  });

  it("links admins, and only admins, to the archive", async () => {
    const first = renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect((await screen.findByText("Recovery key archive")).tagName).toBe("A");
    first.unmount();

    renderAs("maintainer")(<RecoveryKeyCard host={host} />);
    await screen.findByText(KEY_ID);
    expect(screen.queryByText("Recovery key archive")).not.toBeInTheDocument();
  });
});

describe("RecoveryKeyArchivePage", () => {
  const archived = {
    id: 3,
    host_id: 1,
    host_name: "PC-1",
    hostname: "DESKTOP-B4DHO95",
    computer: "DESKTOP-B4DHO95",
    hardware_serial: "5CD1234XYZ",
    recovery_key_id: KEY_ID,
    volume: "C:",
    stored_at: "2026-11-23T12:00:00Z",
    confirmed: true,
  };

  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.archive.mockResolvedValue({ keys: [archived] });
    mockedAPI.revealArchived.mockResolvedValue({
      host_id: 1,
      keys: [{ ...info, recovery_password: KEY }],
    });
    mockedCopy.mockResolvedValue(undefined);
  });

  it("is for admins only", async () => {
    renderAs("maintainer")(<RecoveryKeyArchivePage />);
    expect(
      await screen.findByText(/Only admins can open the recovery key archive/)
    ).toBeVisible();
    expect(mockedAPI.archive).not.toHaveBeenCalled();
  });

  it("lists the keys of deleted devices and searches them", async () => {
    const { user } = renderAs("admin")(<RecoveryKeyArchivePage />);
    expect(await screen.findByText("PC-1")).toBeVisible();
    expect(screen.getByText("5CD1234XYZ")).toBeVisible();
    expect(screen.getByText(KEY_ID)).toBeVisible();
    expect(mockedAPI.archive).toHaveBeenCalledWith("");

    await user.type(screen.getByRole("textbox"), "5CD");
    await waitFor(() => expect(mockedAPI.archive).toHaveBeenCalledWith("5CD"));
  });

  it("keeps the search box when the archive cannot be loaded", async () => {
    mockedAPI.archive.mockRejectedValue(new Error("down"));
    renderAs("admin")(<RecoveryKeyArchivePage />);
    expect(
      await screen.findByText(/The archive could not be loaded/)
    ).toBeVisible();
    expect(screen.getByRole("textbox")).toBeInTheDocument();
  });

  it("says so when nothing matches", async () => {
    mockedAPI.archive.mockResolvedValue({ keys: [] });
    renderAs("admin")(<RecoveryKeyArchivePage />);
    expect(await screen.findByText("The archive is empty")).toBeVisible();
  });

  it("shows a key only after asking, and names the key ID to compare", async () => {
    const { user } = renderAs("admin")(<RecoveryKeyArchivePage />);
    await user.click(
      await screen.findByRole("button", {
        name: "Show the recovery key of PC-1",
      })
    );
    expect(screen.getByText(/was deleted from Fleet/)).toBeVisible();
    expect(screen.getByText(/is recorded with your name/)).toBeVisible();
    expect(mockedAPI.revealArchived).not.toHaveBeenCalled();
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Show key" }));
    expect(await screen.findByText(KEY)).toBeVisible();
    expect(mockedAPI.revealArchived).toHaveBeenCalledWith(3);

    await user.click(screen.getByRole("button", { name: /Copy key/ }));
    await waitFor(() => expect(mockedCopy).toHaveBeenCalledWith(KEY));

    await user.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.queryByText(KEY)).not.toBeInTheDocument();
  });

  it("can be left without showing anything", async () => {
    const { user } = renderAs("admin")(<RecoveryKeyArchivePage />);
    await user.click(
      await screen.findByRole("button", {
        name: "Show the recovery key of PC-1",
      })
    );
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(mockedAPI.revealArchived).not.toHaveBeenCalled();
    expect(
      screen.queryByText(/was deleted from Fleet/)
    ).not.toBeInTheDocument();
  });
});
