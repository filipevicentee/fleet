// CUSTOM: erase
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { notify } from "components/ToastNotification";
import { createCustomRenderer } from "test/test-utils";

import customEraseAPI, {
  ICustomErase,
  ICustomEraseOverview,
} from "./customEraseAPI";
import EraseDeviceModal from "./EraseDeviceModal";
import { EraseKeyNote, EraseStatusTag, eraseTag } from "./EraseStatus";

jest.mock("./customEraseAPI", () => ({
  __esModule: true,
  ...jest.requireActual("./customEraseAPI"),
  default: {
    status: jest.fn(),
    erase: jest.fn(),
    cancel: jest.fn(),
    dismiss: jest.fn(),
  },
}));
const api = customEraseAPI as jest.Mocked<typeof customEraseAPI>;

const render = createCustomRenderer({ withBackendMock: true });
const host = { id: 7, display_name: "PC-1", status: "online" };

const overview = (
  patch: Partial<ICustomEraseOverview> = {}
): ICustomEraseOverview => ({
  host_id: 7,
  supported: true,
  can_erase: true,
  name: "PC-1",
  latest: null,
  ...patch,
});

const PICKED_UP =
  "The device has picked the erase up. It can no longer be withdrawn.";

const request = (patch: Partial<ICustomErase> = {}): ICustomErase => ({
  id: 3,
  status: "pending",
  can_withdraw: true,
  requested_by: "it@example.com",
  requested_at: "2026-12-03T10:00:00Z",
  ...patch,
});

describe("EraseDeviceModal", () => {
  beforeEach(() => jest.resetAllMocks());

  it("warns, and erases only once the device's name is typed exactly", async () => {
    api.status.mockResolvedValue(overview());
    api.erase.mockResolvedValue(overview({ latest: request() }));
    const { user } = render(
      <EraseDeviceModal host={host} onExit={jest.fn()} />
    );

    expect(await screen.findByText("It cannot be undone.")).toBeVisible();
    expect(
      screen.getByText(/Fleet cannot tell you when the erase has finished/)
    ).toBeVisible();
    // What can stop it, and what a wipe that is cut short leaves behind.
    expect(
      screen.getByText(/the Windows drive has less than 10 GB free/)
    ).toBeVisible();
    expect(
      screen.getByText(
        /it may start again as it was, or Windows may have to be installed again from a USB stick/
      )
    ).toBeVisible();
    expect(screen.queryByText(/goes on even if/)).not.toBeInTheDocument();
    expect(
      screen.queryByText(/This device is offline/)
    ).not.toBeInTheDocument();

    const button = screen.getByRole("button", { name: "Erase device" });
    expect(button).toBeDisabled();
    const field = screen.getByRole("textbox");
    await user.type(field, "pc-1");
    expect(button).toBeDisabled();
    await user.clear(field);
    await user.type(field, "PC-1");
    expect(button).toBeEnabled();
    expect(api.erase).not.toHaveBeenCalled();

    await user.click(button);
    await waitFor(() => expect(api.erase).toHaveBeenCalledWith(7, "PC-1"));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to pick up the erase"
    );
  });

  it("says that an offline device erases itself whenever it comes back", async () => {
    api.status.mockResolvedValue(overview());
    render(
      <EraseDeviceModal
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
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText("5CG1234XYZ")).toBeVisible();
  });

  it("withdraws an erase that the device has not picked up, in the server's words", async () => {
    const success = jest.spyOn(notify, "success");
    api.status.mockResolvedValue(overview({ latest: request() }));
    api.cancel.mockResolvedValue(
      overview({
        latest: request({
          status: "canceled",
          can_withdraw: false,
          detail:
            "Withdrawn before the device picked it up. Nothing was erased.",
        }),
      })
    );
    const { user } = render(
      <EraseDeviceModal host={host} onExit={jest.fn()} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Withdraw the erase" })
    );
    await waitFor(() => expect(api.cancel).toHaveBeenCalledWith(7));
    await waitFor(() =>
      expect(success).toHaveBeenCalledWith(
        "Withdrawn before the device picked it up. Nothing was erased."
      )
    );
    // Back on the form, with a word about what became of the last one.
    expect(
      await screen.findByText(/The last erase asked for here did not happen/)
    ).toBeVisible();
    expect(screen.getByText(/Nothing was erased/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Erase device" })).toBeDisabled();
  });

  it("offers no withdrawal once the device has picked the erase up", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          can_withdraw: false,
          picked_up_at: "2026-12-03T10:00:20Z",
          detail: PICKED_UP,
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to answer"
    );
    expect(screen.getByText(PICKED_UP)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Withdraw the erase" })
    ).not.toBeInTheDocument();
  });

  it("says so when a withdrawal comes too late, and never that nothing was erased", async () => {
    const success = jest.spyOn(notify, "success");
    const failure = jest.spyOn(notify, "error");
    api.status.mockResolvedValueOnce(overview({ latest: request() }));
    // The device picked it up in the moment before the click.
    api.status.mockResolvedValue(
      overview({
        latest: request({
          can_withdraw: false,
          picked_up_at: "2026-12-03T10:00:20Z",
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
              "Too late: the device has already picked the erase up. It can no longer be withdrawn.",
          },
        ],
      },
    });
    const { user } = render(
      <EraseDeviceModal host={host} onExit={jest.fn()} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Withdraw the erase" })
    );
    await waitFor(() =>
      expect(failure).toHaveBeenCalledWith(
        expect.stringContaining("Too late"),
        expect.anything()
      )
    );
    expect(success).not.toHaveBeenCalled();
    expect(await screen.findByText(PICKED_UP)).toBeVisible();
    expect(screen.queryByText(/Nothing was erased/)).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Withdraw the erase" })
    ).not.toBeInTheDocument();
  });

  it("does not say that an erase did not happen when nobody knows", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "canceled",
          can_withdraw: false,
          picked_up_at: "2026-12-03T10:00:20Z",
          detail:
            "The device had picked the erase up and never answered; then it enrolled afresh. Most likely it was erased.",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText(/Most likely it was erased/)).toBeVisible();
    expect(screen.queryByText(/did not happen/)).not.toBeInTheDocument();
  });

  it("does not say that an erase did not happen when the device's answer was unclear, and lets an admin ask again", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "unclear",
          can_withdraw: false,
          picked_up_at: "2026-12-03T10:00:20Z",
          detail:
            "The device ran the erase script and did not say whether the erase was started (the script may have been stopped half-way). It may be erasing itself. If it goes on reporting to Fleet, it was not erased, and you can ask again.",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText(/It may be erasing itself/)).toBeVisible();
    expect(
      screen.getByText(/About the last erase asked for here/)
    ).toBeVisible();
    expect(screen.queryByText(/did not happen/)).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Withdraw the erase" })
    ).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Erase device" })).toBeDisabled();
  });

  it("says when the device accepted an erase that had been canceled in Fleet", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "accepted",
          can_withdraw: false,
          accepted_at: "2026-12-03T10:01:00Z",
          detail:
            "It had been canceled in Fleet, but the device already had it.",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText(/the device already had it/)).toBeVisible();
    expect(screen.getByText(/accepted the erase on/)).toBeVisible();
  });

  it("says when the device accepted, and that nothing more will be heard", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "accepted",
          accepted_at: "2026-12-03T10:01:00Z",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText(/accepted the erase on/)).toBeVisible();
    expect(screen.getByText(/does not report again/)).toBeVisible();
    expect(screen.getByText(/Do not delete the device in Fleet/)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Erase device" })
    ).not.toBeInTheDocument();
  });

  it("says when an accepted erase did not go through, and lets an admin try again", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "accepted",
          accepted_at: "2026-12-03T10:01:00Z",
          outcome: "still_there",
        }),
      })
    );
    const { user } = render(
      <EraseDeviceModal host={host} onExit={jest.fn()} />
    );
    // What Fleet saw, and no more than that.
    expect(
      await screen.findByText(
        /is reporting to Fleet again with the same agent as before/
      )
    ).toBeVisible();
    expect(
      screen.getByText(/it was not erased, or it was put back as it was/)
    ).toBeVisible();
    expect(
      screen.queryByText(/Do not delete the device in Fleet/)
    ).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Erase again" }));
    expect(screen.getByRole("button", { name: "Erase device" })).toBeDisabled();
    expect(api.dismiss).not.toHaveBeenCalled();
  });

  it("lets an admin dismiss an erase that did not go through", async () => {
    const stillThere = request({
      status: "accepted",
      accepted_at: "2026-12-03T10:01:00Z",
      outcome: "still_there",
    });
    api.status.mockResolvedValue(overview({ latest: stillThere }));
    api.dismiss.mockResolvedValue(
      overview({ latest: { ...stillThere, outcome: "dismissed" } })
    );
    const success = jest.spyOn(notify, "success").mockImplementation(jest.fn());
    const onExit = jest.fn();
    const { user } = render(<EraseDeviceModal host={host} onExit={onExit} />);

    expect(
      await screen.findByText(/Dismissing changes nothing on the device/)
    ).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Dismiss" }));
    await waitFor(() => expect(api.dismiss).toHaveBeenCalledWith(7));
    await waitFor(() => expect(onExit).toHaveBeenCalled());
    expect(success).toHaveBeenCalledWith(expect.stringMatching(/^Dismissed/));
    expect(api.erase).not.toHaveBeenCalled();
  });

  it("says why when dismissing fails, and stays open", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "accepted",
          accepted_at: "2026-12-03T10:01:00Z",
          outcome: "still_there",
        }),
      })
    );
    api.dismiss.mockRejectedValue({
      data: {
        errors: [
          {
            name: "base",
            reason:
              "There is no erase that did not go through to dismiss for this device.",
          },
        ],
      },
    });
    const failed = jest.spyOn(notify, "error").mockImplementation(jest.fn());
    const onExit = jest.fn();
    const { user } = render(<EraseDeviceModal host={host} onExit={onExit} />);
    await user.click(await screen.findByRole("button", { name: "Dismiss" }));
    await waitFor(() =>
      expect(failed).toHaveBeenCalledWith(
        "There is no erase that did not go through to dismiss for this device.",
        expect.anything()
      )
    );
    expect(onExit).not.toHaveBeenCalled();
  });

  it("offers only admins the dismissal", async () => {
    api.status.mockResolvedValue(
      overview({
        can_erase: false,
        latest: request({
          status: "accepted",
          accepted_at: "2026-12-03T10:01:00Z",
          outcome: "still_there",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/with the same agent as before/)
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Dismiss" })
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Erase again" })
    ).not.toBeInTheDocument();
  });

  it("shows an ordinary device again once an erase was dismissed", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "accepted",
          accepted_at: "2026-12-03T10:01:00Z",
          outcome: "dismissed",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByText("It cannot be undone.")).toBeVisible();
    expect(
      screen.queryByText(/with the same agent as before/)
    ).not.toBeInTheDocument();
  });

  it("shows the device's reason when it refused", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: request({
          status: "failed",
          detail:
            "The Windows Recovery Environment is off on this device and could not be switched on.",
        }),
      })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/Windows Recovery Environment is off/)
    ).toBeVisible();
  });

  it("is for admins, and for Windows devices", async () => {
    api.status.mockResolvedValue(overview({ can_erase: false }));
    const first = render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText("Only admins can erase a device.")
    ).toBeVisible();
    expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
    first.unmount();

    api.status.mockResolvedValue(overview({ supported: false }));
    render(<EraseDeviceModal host={{ ...host, id: 8 }} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/only available for Windows devices/)
    ).toBeVisible();
  });

  it("lets a maintainer see a pending erase, but not withdraw it", async () => {
    api.status.mockResolvedValue(
      overview({ can_erase: false, latest: request() })
    );
    render(<EraseDeviceModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByRole("status")).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Withdraw the erase" })
    ).not.toBeInTheDocument();
  });
});

describe("the marker next to the host's name", () => {
  beforeEach(() => jest.resetAllMocks());

  it("says what state an erase is in, and nothing when there is nothing to say", () => {
    expect(eraseTag(null)).toBeNull();
    expect(eraseTag(request())?.text).toBe("Erase pending");
    expect(
      eraseTag(request({ picked_up_at: "2026-12-03T10:00:20Z" }))?.text
    ).toBe("Erase picked up");
    expect(eraseTag(request({ status: "accepted" }))?.text).toBe(
      "Erase accepted"
    );
    expect(
      eraseTag(request({ status: "accepted", outcome: "still_there" }))?.text
    ).toBe("Erase did not go through");
    // The device had it and did not say what became of it: that stays in sight.
    expect(
      eraseTag(
        request({ status: "unclear", picked_up_at: "2026-12-03T10:00:20Z" })
      )?.text
    ).toBe("Erase not confirmed");
    // Back after the erase, dismissed, withdrawn, or refused: an ordinary device again.
    expect(
      eraseTag(request({ status: "accepted", outcome: "returned" }))
    ).toBeNull();
    expect(
      eraseTag(request({ status: "accepted", outcome: "dismissed" }))
    ).toBeNull();
    expect(eraseTag(request({ status: "canceled" }))).toBeNull();
    expect(eraseTag(request({ status: "failed" }))).toBeNull();
  });

  it("opens the dialog when clicked", async () => {
    api.status.mockResolvedValue(overview({ latest: request() }));
    const onClick = jest.fn();
    const { user } = render(<EraseStatusTag hostId={7} onClick={onClick} />);
    await user.click(
      await screen.findByRole("button", { name: "Erase pending" })
    );
    expect(onClick).toHaveBeenCalled();
  });
});

describe("the note under a BitLocker key", () => {
  beforeEach(() => jest.resetAllMocks());
  const accepted = request({
    status: "accepted",
    accepted_at: "2026-12-03T10:01:00Z",
  });

  it("says that an erase after the key was stored may have made it useless", async () => {
    api.status.mockResolvedValue(overview({ latest: accepted }));
    render(
      <EraseKeyNote hostId={7} newestKeyStoredAt="2026-12-02T15:37:26Z" />
    );
    expect(
      await screen.findByText(
        /If the erase went through, this key no longer opens it/
      )
    ).toBeVisible();
  });

  it("says nothing about a key from after the erase, or when nothing was accepted", async () => {
    api.status.mockResolvedValue(overview({ latest: accepted }));
    const first = render(
      <EraseKeyNote hostId={7} newestKeyStoredAt="2026-12-04T09:00:00Z" />
    );
    await waitFor(() => expect(api.status).toHaveBeenCalled());
    expect(first.container).toBeEmptyDOMElement();
    first.unmount();

    api.status.mockResolvedValue(overview({ latest: request() }));
    const second = render(
      <EraseKeyNote hostId={8} newestKeyStoredAt="2026-12-02T15:37:26Z" />
    );
    await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
    expect(second.container).toBeEmptyDOMElement();
  });

  it("says that the key still fits when the erase did not go through", async () => {
    api.status.mockResolvedValue(
      overview({ latest: { ...accepted, outcome: "still_there" } })
    );
    render(
      <EraseKeyNote hostId={7} newestKeyStoredAt="2026-12-02T15:37:26Z" />
    );
    expect(
      await screen.findByText(/so this key should still fit/)
    ).toBeVisible();
  });

  it("says nothing once the erase was dismissed", async () => {
    api.status.mockResolvedValue(
      overview({ latest: { ...accepted, outcome: "dismissed" } })
    );
    const { container } = render(
      <EraseKeyNote hostId={7} newestKeyStoredAt="2026-12-02T15:37:26Z" />
    );
    await waitFor(() => expect(api.status).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
