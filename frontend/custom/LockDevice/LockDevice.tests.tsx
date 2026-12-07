// CUSTOM: lock
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { notify } from "components/ToastNotification";
import { createCustomRenderer } from "test/test-utils";

import customLockAPI, {
  ICustomLock,
  ICustomLockOverview,
} from "./customLockAPI";
import LockDeviceModal from "./LockDeviceModal";
import {
  LOCK_LOCKED_REFRESH_MS,
  LOCK_PENDING_REFRESH_MS,
  LockKeyNote,
  lockRefreshInterval,
  LockStatusTag,
  lockTag,
} from "./LockStatus";

jest.mock("./customLockAPI", () => ({
  __esModule: true,
  ...jest.requireActual("./customLockAPI"),
  default: {
    status: jest.fn(),
    lock: jest.fn(),
    cancel: jest.fn(),
  },
}));
const api = customLockAPI as jest.Mocked<typeof customLockAPI>;

const render = createCustomRenderer({ withBackendMock: true });
const host = { id: 7, display_name: "PC-1", status: "online" };
const KEY_ID = "{11111111-AAAA-BBBB-CCCC-000000000001}";

const overview = (
  patch: Partial<ICustomLockOverview> = {}
): ICustomLockOverview => ({
  host_id: 7,
  supported: true,
  can_lock: true,
  name: "PC-1",
  latest: null,
  ...patch,
});

const PICKED_UP =
  "The device has picked the lock up. It can no longer be withdrawn.";

const request = (patch: Partial<ICustomLock> = {}): ICustomLock => ({
  id: 3,
  status: "pending",
  can_withdraw: true,
  requested_by: "it@example.com",
  requested_at: "2026-12-07T10:00:00Z",
  recovery_key_id: KEY_ID,
  ...patch,
});

const locked = (patch: Partial<ICustomLock> = {}) =>
  request({
    status: "locked",
    can_withdraw: false,
    picked_up_at: "2026-12-07T10:00:20Z",
    locked_at: "2026-12-07T10:00:30Z",
    ...patch,
  });

describe("LockDeviceModal", () => {
  beforeEach(() => jest.resetAllMocks());

  it("says what happens, and locks only once the device's name is typed exactly", async () => {
    api.status.mockResolvedValue(overview());
    api.lock.mockResolvedValue(overview({ latest: request() }));
    const { user } = render(<LockDeviceModal host={host} onExit={jest.fn()} />);

    expect(
      await screen.findByText(/into the BitLocker recovery screen/)
    ).toBeVisible();
    expect(
      screen.getByText(/without a warning to whoever is using it/)
    ).toBeVisible();
    expect(screen.getByText(/Nothing on the device is removed/)).toBeVisible();
    expect(
      screen.getByText(/first checks that the key Fleet holds opens its drive/)
    ).toBeVisible();
    expect(
      screen.queryByText(/This device is offline/)
    ).not.toBeInTheDocument();

    const button = screen.getByRole("button", { name: "Lock device" });
    expect(button).toBeDisabled();
    const field = screen.getByRole("textbox");
    await user.type(field, "pc-1");
    expect(button).toBeDisabled();
    await user.clear(field);
    await user.type(field, "PC-1");
    expect(button).toBeEnabled();
    expect(api.lock).not.toHaveBeenCalled();

    await user.click(button);
    await waitFor(() => expect(api.lock).toHaveBeenCalledWith(7, "PC-1"));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to pick up the lock"
    );
  });

  it("says that an offline device locks itself whenever it comes back", async () => {
    api.status.mockResolvedValue(overview());
    render(
      <LockDeviceModal
        host={{ ...host, status: "offline" }}
        onExit={jest.fn()}
      />
    );
    expect(
      await screen.findByText(/the next time it connects to Fleet, whenever/)
    ).toBeVisible();
  });

  it("names the device by its serial number too, where Fleet knows it", async () => {
    api.status.mockResolvedValue(overview({ serial: "5CG1234XYZ" }));
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText("5CG1234XYZ")).toBeVisible();
  });

  it("offers no lock while Fleet could not unlock the device again, and says why", async () => {
    api.status.mockResolvedValue(
      overview({
        key_problem:
          "Fleet holds no recovery key for this device, so nobody could unlock it again.",
      })
    );
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/Fleet holds no recovery key for this device/)
    ).toBeVisible();
    expect(screen.getByText(/cannot be locked right now/)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Lock device" })
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });

  it("is for admins, and for Windows devices", async () => {
    api.status.mockResolvedValue(overview({ can_lock: false }));
    const first = render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText("Only admins can lock a device.")
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Lock device" })
    ).not.toBeInTheDocument();
    first.unmount();

    api.status.mockResolvedValue(overview({ supported: false }));
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/only available for Windows devices for now/)
    ).toBeVisible();
  });

  it("withdraws a lock that the device has not picked up, in the server's words", async () => {
    const success = jest.spyOn(notify, "success");
    api.status.mockResolvedValue(overview({ latest: request() }));
    api.cancel.mockResolvedValue(
      overview({
        latest: request({
          status: "canceled",
          can_withdraw: false,
          detail:
            "Withdrawn before the device picked it up. Nothing was locked.",
        }),
      })
    );
    const { user } = render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    await user.click(
      await screen.findByRole("button", { name: "Withdraw the lock" })
    );
    await waitFor(() => expect(api.cancel).toHaveBeenCalledWith(7));
    await waitFor(() =>
      expect(success).toHaveBeenCalledWith(
        "Withdrawn before the device picked it up. Nothing was locked."
      )
    );
    // Back on the form, with a word about what became of the last one.
    expect(
      await screen.findByText(/The last lock asked for here did not happen/)
    ).toBeVisible();
    expect(screen.getByText(/Nothing was locked/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Lock device" })).toBeDisabled();
  });

  it("offers no withdrawal once the device has picked the lock up", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          can_withdraw: false,
          picked_up_at: "2026-12-07T10:00:20Z",
          detail: PICKED_UP,
        }),
      })
    );
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to answer"
    );
    expect(screen.getByText(PICKED_UP)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Withdraw the lock" })
    ).not.toBeInTheDocument();
  });

  it("says so when a withdrawal comes too late, and never that nothing was locked", async () => {
    const success = jest.spyOn(notify, "success");
    const failure = jest.spyOn(notify, "error");
    api.status.mockResolvedValueOnce(overview({ latest: request() }));
    // The device picked it up in the moment before the click.
    api.status.mockResolvedValue(
      overview({
        latest: request({
          can_withdraw: false,
          picked_up_at: "2026-12-07T10:00:20Z",
          detail: PICKED_UP,
        }),
      })
    );
    api.cancel.mockRejectedValue({
      status: 409,
      data: {
        errors: [
          {
            name: "base",
            reason:
              "Too late: the device has already picked the lock up. It can no longer be withdrawn.",
          },
        ],
      },
    });
    const { user } = render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    await user.click(
      await screen.findByRole("button", { name: "Withdraw the lock" })
    );
    await waitFor(() =>
      expect(failure).toHaveBeenCalledWith(
        expect.stringContaining("Too late"),
        expect.anything()
      )
    );
    expect(success).not.toHaveBeenCalled();
    expect(await screen.findByText(PICKED_UP)).toBeVisible();
    expect(screen.queryByText(/Nothing was locked/)).not.toBeInTheDocument();
  });

  it("shows the server's reason when the lock could not be asked for", async () => {
    const failure = jest.spyOn(notify, "error");
    api.status.mockResolvedValue(overview());
    api.lock.mockRejectedValue({
      status: 409,
      data: {
        errors: [
          {
            name: "base",
            reason:
              "An erase is on its way to this device. Withdraw it first if the device should be locked instead.",
          },
        ],
      },
    });
    const { user } = render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    await user.type(await screen.findByRole("textbox"), "PC-1");
    await user.click(screen.getByRole("button", { name: "Lock device" }));
    await waitFor(() =>
      expect(failure).toHaveBeenCalledWith(
        expect.stringContaining("An erase is on its way"),
        expect.anything()
      )
    );
  });

  it("says how to unlock a locked device, and offers no second lock", async () => {
    api.status.mockResolvedValue(overview({ latest: locked() }));
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText(/was locked on/)).toBeVisible();
    expect(screen.getByText(/by it@example.com/)).toBeVisible();
    expect(
      screen.getByText(/shows the BitLocker recovery screen/)
    ).toBeVisible();
    expect(screen.getByText("To unlock it")).toBeVisible();
    // The key to look for: the recovery screen shows the same ID.
    expect(screen.getByText(KEY_ID)).toBeVisible();
    expect(
      screen.getByText(/puts its automatic start back and replaces the key/)
    ).toBeVisible();
    expect(screen.getByText(/Do not delete the device in Fleet/)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Lock device" })
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
  });

  it("says when a locked device has not restarted yet", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: locked({
          not_restarted: true,
          detail:
            "The device has not restarted since it was locked, so it is not showing the recovery screen yet.",
        }),
      })
    );
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/is not showing the recovery screen yet/)
    ).toBeVisible();
    expect(
      screen.getByText(/asks for its BitLocker recovery key from its next/)
    ).toBeVisible();
    expect(
      screen.queryByText(/shows the BitLocker recovery screen and only/)
    ).not.toBeInTheDocument();
  });

  it("does not say that a lock did not happen when nobody knows", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "unclear",
          can_withdraw: false,
          picked_up_at: "2026-12-07T10:00:20Z",
          detail:
            "The device ran the lock and did not say whether it locked itself. It may ask for its recovery key at its next start.",
        }),
      })
    );
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/It may ask for its recovery key at its next/)
    ).toBeVisible();
    expect(screen.getByText(/It may be locked/)).toBeVisible();
    expect(screen.getByText("To unlock it")).toBeVisible();
    expect(screen.queryByText(/did not happen/)).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Lock device" })
    ).not.toBeInTheDocument();
  });

  it("offers the form again once the device is unlocked, or was refused", async () => {
    api.status.mockResolvedValue(
      overview({ latest: locked({ unlocked_at: "2026-12-07T11:00:00Z" }) })
    );
    const first = render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByRole("button", { name: "Lock device" })
    ).toBeDisabled();
    expect(screen.queryByText("To unlock it")).not.toBeInTheDocument();
    expect(screen.queryByText(/did not happen/)).not.toBeInTheDocument();
    first.unmount();

    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "failed",
          can_withdraw: false,
          detail: "BitLocker protection is off on drive C:",
        }),
      })
    );
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/The last lock asked for here did not happen/)
    ).toBeVisible();
    expect(
      screen.getByText(/BitLocker protection is off on drive C:/)
    ).toBeVisible();
    expect(screen.getByRole("button", { name: "Lock device" })).toBeDisabled();
  });

  it("says so when the lock state cannot be loaded", async () => {
    api.status.mockRejectedValue({ status: 500 });
    render(<LockDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/Couldn't load this device's lock state/)
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Lock device" })
    ).not.toBeInTheDocument();
  });
});

describe("lockTag", () => {
  it("says nothing where there is nothing to say", () => {
    expect(lockTag(null)).toBeNull();
    expect(lockTag(request({ status: "canceled" }))).toBeNull();
    expect(lockTag(request({ status: "failed" }))).toBeNull();
    // Unlocked again, or made sure of: over.
    expect(lockTag(locked({ unlocked_at: "2026-12-07T11:00:00Z" }))).toBeNull();
    expect(
      lockTag(
        request({ status: "unclear", unlocked_at: "2026-12-07T11:00:00Z" })
      )
    ).toBeNull();
  });

  it("marks a lock on its way, a locked device, and what is not known", () => {
    expect(lockTag(request())?.text).toBe("Lock pending");
    expect(
      lockTag(request({ picked_up_at: "2026-12-07T10:00:20Z" }))?.text
    ).toBe("Lock picked up");
    expect(lockTag(locked())).toMatchObject({ text: "Locked", kind: "error" });
    expect(lockTag(locked({ not_restarted: true }))).toMatchObject({
      text: "Locked, not restarted",
      kind: "warning",
    });
    expect(lockTag(request({ status: "unclear" }))).toMatchObject({
      text: "Lock not confirmed",
      kind: "warning",
    });
  });
});

describe("lockRefreshInterval", () => {
  const at = (time: string) => Date.parse(time);

  it("looks often while an answer is about to come, seldom while waiting for a device that is off", () => {
    // Just asked for, or just picked up.
    expect(lockRefreshInterval(request(), at("2026-12-07T10:00:30Z"))).toBe(
      LOCK_PENDING_REFRESH_MS
    );
    expect(
      lockRefreshInterval(
        request({ picked_up_at: "2026-12-08T09:00:00Z" }),
        at("2026-12-08T09:00:10Z")
      )
    ).toBe(LOCK_PENDING_REFRESH_MS);
    // Waiting since yesterday for a device that is off.
    expect(lockRefreshInterval(request(), at("2026-12-08T09:00:00Z"))).toBe(
      LOCK_LOCKED_REFRESH_MS
    );
  });

  it("goes on looking while the device is or may be locked, and stops when nothing is open", () => {
    expect(lockRefreshInterval(locked())).toBe(LOCK_LOCKED_REFRESH_MS);
    expect(lockRefreshInterval(request({ status: "unclear" }))).toBe(
      LOCK_LOCKED_REFRESH_MS
    );
    expect(
      lockRefreshInterval(locked({ unlocked_at: "2026-12-07T11:00:00Z" }))
    ).toBe(false);
    expect(lockRefreshInterval(request({ status: "failed" }))).toBe(false);
    expect(lockRefreshInterval(request({ status: "canceled" }))).toBe(false);
    expect(lockRefreshInterval(null)).toBe(false);
  });
});

describe("LockStatusTag", () => {
  beforeEach(() => jest.resetAllMocks());

  it("shows next to the name while the device is locked, and opens the dialog", async () => {
    api.status.mockResolvedValue(overview({ latest: locked() }));
    const onClick = jest.fn();
    const { user } = render(<LockStatusTag hostId={7} onClick={onClick} />);
    await user.click(await screen.findByRole("button", { name: "Locked" }));
    expect(onClick).toHaveBeenCalled();
  });

  it("shows nothing for a device that was never locked", async () => {
    api.status.mockResolvedValue(overview());
    render(<LockStatusTag hostId={7} onClick={jest.fn()} />);
    await waitFor(() => expect(api.status).toHaveBeenCalledWith(7));
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});

describe("LockKeyNote", () => {
  beforeEach(() => jest.resetAllMocks());

  it("says under the key that it opens a locked device", async () => {
    api.status.mockResolvedValue(overview({ latest: locked() }));
    render(<LockKeyNote hostId={7} />);
    expect(
      await screen.findByText(/This device is locked from Fleet. This key/)
    ).toBeVisible();
  });

  it("does not send anyone to a recovery screen the device is not showing yet", async () => {
    api.status.mockResolvedValue(
      overview({ latest: locked({ not_restarted: true }) })
    );
    render(<LockKeyNote hostId={7} />);
    expect(
      await screen.findByText(
        /was locked from Fleet and has not restarted yet. From its next restart on it asks for this key/
      )
    ).toBeVisible();
    expect(
      screen.queryByText(/This device is locked from Fleet/)
    ).not.toBeInTheDocument();
  });

  it("says less when it is not known, and nothing when the device is not locked", async () => {
    api.status.mockResolvedValue(
      overview({ latest: request({ status: "unclear" }) })
    );
    const first = render(<LockKeyNote hostId={7} />);
    expect(
      await screen.findByText(/This device may be locked from Fleet/)
    ).toBeVisible();
    first.unmount();

    api.status.mockResolvedValue(
      overview({ latest: locked({ unlocked_at: "2026-12-07T11:00:00Z" }) })
    );
    render(<LockKeyNote hostId={7} />);
    await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
    expect(screen.queryByText(/locked from Fleet/)).not.toBeInTheDocument();
  });
});
