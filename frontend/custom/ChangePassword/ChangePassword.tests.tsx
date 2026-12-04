// CUSTOM: passwords
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import ChangePasswordModal from "./ChangePasswordModal";
import customPasswordAPI, {
  ICustomPasswordChange,
  ICustomPasswordOverview,
} from "./customPasswordAPI";

jest.mock("./customPasswordAPI", () => ({
  __esModule: true,
  default: { status: jest.fn(), change: jest.fn(), reveal: jest.fn() },
}));
const api = customPasswordAPI as jest.Mocked<typeof customPasswordAPI>;

const render = createCustomRenderer({ withBackendMock: true });
const host = { id: 7, display_name: "PC-1", status: "online" };

const overview = (
  patch: Partial<ICustomPasswordOverview> = {}
): ICustomPasswordOverview => ({
  host_id: 7,
  supported: true,
  configured: true,
  accounts: ["Administrator", "joao", "maria"],
  latest: null,
  keep_hours: 24,
  ...patch,
});

const change = (
  patch: Partial<ICustomPasswordChange> = {}
): ICustomPasswordChange => ({
  id: 12,
  username: "maria",
  force_change: true,
  typed: false,
  sign_out: false,
  status: "pending",
  requested_by: "it@example.com",
  requested_at: new Date().toISOString(),
  views: 0,
  ...patch,
});

const ready = (patch: Partial<ICustomPasswordChange> = {}) =>
  change({
    status: "ready",
    changed_at: new Date().toISOString(),
    readable_until: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
    ...patch,
  });

describe("ChangePasswordModal", () => {
  beforeEach(() => jest.resetAllMocks());

  it("lets IT pick one of the device's accounts, and asks for a new password at the next sign-in by default", async () => {
    api.status.mockResolvedValue(overview());
    api.change.mockResolvedValue(overview({ latest: change() }));
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );

    expect(
      await screen.findByText(/Type a password for the account, or leave/)
    ).toBeVisible();
    expect(screen.getByText(/read here for 24 hours/)).toBeVisible();
    const force = screen.getByRole("checkbox", {
      name: /Ask for a new password at the next sign-in/,
    });
    expect(force).toBeChecked();

    // Nothing is sent without an account.
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(
      await screen.findByText("Choose an account", { selector: "label" })
    ).toBeVisible();
    expect(api.change).not.toHaveBeenCalled();

    await user.click(screen.getByRole("combobox", { name: "Account" }));
    await user.click(await screen.findByText("maria"));
    await user.click(screen.getByRole("button", { name: "Change password" }));

    await waitFor(() =>
      expect(api.change).toHaveBeenCalledWith(7, "maria", true, "", false)
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to change the password of maria"
    );
    expect(screen.getByText(/usually takes less than a minute/)).toBeVisible();
  });

  it("can leave the new password as the account's password", async () => {
    api.status.mockResolvedValue(overview({ accounts: ["maria"] }));
    api.change.mockResolvedValue(
      overview({ latest: change({ force_change: false }) })
    );
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );

    await user.click(
      await screen.findByRole("checkbox", {
        name: /Ask for a new password at the next sign-in/,
      })
    );
    // The device's only account needs no picking.
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() =>
      expect(api.change).toHaveBeenCalledWith(7, "maria", false, "", false)
    );
  });

  it("signs the account out right after the change only when IT ticks that, and says what came of it", async () => {
    api.status.mockResolvedValue(overview({ accounts: ["maria"] }));
    api.change.mockResolvedValue(
      overview({ latest: change({ sign_out: true }) })
    );
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );

    const signOut = await screen.findByRole("checkbox", {
      name: /Sign the account out right after the change/,
    });
    // It closes what the user has open: never on by itself.
    expect(signOut).not.toBeChecked();
    expect(
      screen.getByText(/Anything open and not saved in that session is lost/)
    ).toBeVisible();
    await user.click(signOut);
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() =>
      expect(api.change).toHaveBeenCalledWith(7, "maria", true, "", true)
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to change the password of maria and sign the account out..."
    );
  });

  it("says that the account was signed out, was not signed in, or could not be signed out", async () => {
    api.status.mockResolvedValue(
      overview({ latest: ready({ sign_out: true, sign_out_result: "done" }) })
    );
    const first = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    expect(
      await screen.findByText(/The account was signed out of the device\./)
    ).toBeVisible();
    // The next change does not sign anyone out unless that is ticked again.
    await first.user.click(
      screen.getByRole("button", { name: "Change another password" })
    );
    expect(
      screen.getByRole("checkbox", {
        name: /Sign the account out right after the change/,
      })
    ).not.toBeChecked();
    first.unmount();

    api.status.mockResolvedValue(
      overview({
        latest: ready({ sign_out: true, sign_out_result: "not_signed_in" }),
      })
    );
    const second = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    expect(
      await screen.findByText(/was not signed in on the device/)
    ).toBeVisible();
    second.unmount();

    // What did not plainly work comes as a remark, in the server's words.
    api.status.mockResolvedValue(
      overview({
        latest: ready({
          sign_out: true,
          sign_out_result: "failed",
          note:
            "The password was changed, but the account could not be signed out.",
        }),
      })
    );
    render(<ChangePasswordModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(
        "The password was changed, but the account could not be signed out."
      )
    ).toBeVisible();
    expect(
      screen.queryByText(/The account was signed out of the device/)
    ).not.toBeInTheDocument();
  });

  it("sets a password IT typed, and has nothing to show afterwards", async () => {
    api.status.mockResolvedValue(overview());
    api.change.mockResolvedValue(overview({ latest: change({ typed: true }) }));
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.click(await screen.findByRole("combobox", { name: "Account" }));
    await user.click(await screen.findByText("maria"));
    const field = screen.getByLabelText("Password");
    // Not a browser password field: the browser must not offer to save what is typed here,
    // fill it in or suggest one.
    expect(field).toHaveAttribute("type", "text");
    expect(field).toHaveAttribute("autocomplete", "off");
    await user.type(field, "Summer-2026");
    expect(field).toHaveValue("Summer-2026");
    await user.click(screen.getByRole("button", { name: "Show what I typed" }));
    expect(
      screen.getByRole("button", { name: "Hide what I typed" })
    ).toHaveAttribute("aria-pressed", "true");

    await user.click(screen.getByRole("button", { name: "Change password" }));
    await waitFor(() =>
      expect(api.change).toHaveBeenCalledWith(
        7,
        "maria",
        true,
        "Summer-2026",
        false
      )
    );
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Waiting for PC-1 to change the password of maria"
    );
    expect(
      screen.getByText(/the password you typed is set all the same/)
    ).toBeVisible();
    expect(screen.queryByText("Summer-2026")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue("Summer-2026")).not.toBeInTheDocument();
  });

  it("says that a typed password was set, with nothing to read", async () => {
    api.status.mockResolvedValue(overview());
    api.change.mockResolvedValue(
      overview({
        latest: change({
          typed: true,
          status: "done",
          force_change: false,
          changed_at: new Date().toISOString(),
          note: "This account is disabled.",
        }),
      })
    );
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.click(await screen.findByRole("combobox", { name: "Account" }));
    await user.click(await screen.findByText("maria"));
    await user.type(screen.getByLabelText("Password"), "Summer-2026");
    await user.click(screen.getByRole("button", { name: "Change password" }));

    expect(await screen.findByText(/was set to what you typed/)).toBeVisible();
    expect(screen.getByText(/stays the account's password/)).toBeVisible();
    expect(screen.getByText("This account is disabled.")).toBeVisible();
    expect(
      screen.getByText("A typed password is not kept in Fleet.")
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Show password" })
    ).not.toBeInTheDocument();
    expect(api.reveal).not.toHaveBeenCalled();

    // The next change starts with an empty field.
    await user.click(
      screen.getByRole("button", { name: "Change another password" })
    );
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });

  it("opens on the form when the last change was a typed password", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: change({
          typed: true,
          status: "done",
          changed_at: new Date().toISOString(),
        }),
      })
    );
    render(<ChangePasswordModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByLabelText("Password")).toHaveValue("");
    expect(
      screen.queryByText(/was set to what you typed/)
    ).not.toBeInTheDocument();
  });

  it("does not send a typed password that begins or ends with a space", async () => {
    api.status.mockResolvedValue(overview({ accounts: ["maria"] }));
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.type(await screen.findByLabelText("Password"), "Summer-2026 ");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(
      await screen.findByText("Remove the space at the beginning or end")
    ).toBeVisible();
    expect(api.change).not.toHaveBeenCalled();
  });

  it("shows the new password only on request, and says who has seen it", async () => {
    api.status.mockResolvedValue(
      overview({ latest: ready({ note: "'Password never expires' was on." }) })
    );
    api.reveal.mockResolvedValue({
      username: "maria",
      password: "Abcd-2345-wxyz",
    });
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );

    expect(await screen.findByText(/was changed/)).toBeVisible();
    expect(
      screen.getByText(/Windows asks for a new password at the next sign-in/)
    ).toBeVisible();
    expect(screen.getByText("'Password never expires' was on.")).toBeVisible();
    expect(screen.getByText(/Not shown to anyone yet/)).toBeVisible();
    // What is on screen before the click is a stand-in.
    expect(screen.getByTestId("new-password")).toHaveTextContent(
      "xxxx-xxxx-xxxx"
    );
    expect(api.reveal).not.toHaveBeenCalled();

    api.status.mockResolvedValue(
      overview({
        latest: ready({ views: 1, last_viewed_by: "it@example.com" }),
      })
    );
    await user.click(screen.getByRole("button", { name: "Show password" }));
    expect(await screen.findByText("Abcd-2345-wxyz")).toBeVisible();
    expect(api.reveal).toHaveBeenCalledWith(7, 12);
    expect(
      await screen.findByText(/Shown 1 time, last by it@example.com/)
    ).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Hide password" }));
    expect(screen.queryByText("Abcd-2345-wxyz")).not.toBeInTheDocument();
  });

  it("keeps the password on screen when the refresh after showing it fails", async () => {
    api.status.mockResolvedValueOnce(overview({ latest: ready() }));
    api.status.mockRejectedValue(new Error("network"));
    api.reveal.mockResolvedValue({
      username: "maria",
      password: "Abcd-2345-wxyz",
    });
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Show password" })
    );
    expect(await screen.findByText("Abcd-2345-wxyz")).toBeVisible();
    await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
    expect(screen.getByText("Abcd-2345-wxyz")).toBeVisible();
    expect(
      screen.queryByText(/Couldn't load this device's accounts/)
    ).not.toBeInTheDocument();
  });

  it("says so when the password cannot be fetched, and shows nothing", async () => {
    api.status.mockResolvedValue(overview({ latest: ready() }));
    api.reveal.mockRejectedValue({
      data: {
        errors: [
          { name: "base", reason: "This password is no longer kept in Fleet." },
        ],
      },
    });
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Show password" })
    );
    await waitFor(() => expect(api.reveal).toHaveBeenCalledTimes(1));
    expect(screen.getByTestId("new-password")).toHaveTextContent(
      "xxxx-xxxx-xxxx"
    );
    expect(screen.getByRole("button", { name: "Show password" })).toBeEnabled();
  });

  it("shows a new request, not an answer about the one before that arrives late", async () => {
    // The first answer (the earlier, readable change) is still on its way when the new
    // change is asked for.
    let answerLate: (value: ICustomPasswordOverview) => void = () => undefined;
    api.status.mockResolvedValueOnce(overview({ latest: ready() }));
    api.status.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          answerLate = resolve;
        })
    );
    api.status.mockResolvedValue(
      overview({ latest: change({ id: 13, username: "joao" }) })
    );
    api.reveal.mockResolvedValue({ username: "maria", password: "Abcd-2345" });
    api.change.mockResolvedValue(
      overview({ latest: change({ id: 13, username: "joao" }) })
    );
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    // Showing the password asks the server again (who has seen it): that answer hangs.
    await user.click(
      await screen.findByRole("button", { name: "Show password" })
    );
    await waitFor(() => expect(api.status).toHaveBeenCalledTimes(2));
    await user.click(
      screen.getByRole("button", { name: "Change another password" })
    );
    await user.click(screen.getByRole("combobox", { name: "Account" }));
    await user.click(await screen.findByText("joao"));
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "change the password of joao"
    );
    answerLate(overview({ latest: ready() }));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.getByRole("status")).toHaveTextContent(
      "change the password of joao"
    );
    expect(screen.queryByText(/was changed/)).not.toBeInTheDocument();
  });

  it("goes from waiting to the password when the device has answered", async () => {
    api.status.mockResolvedValueOnce(overview({ latest: change() }));
    api.status.mockResolvedValue(
      overview({ latest: ready({ force_change: false }) })
    );
    render(<ChangePasswordModal host={host} onExit={jest.fn()} />);
    expect(await screen.findByRole("status")).toBeVisible();
    // The dialog asks again by itself while the device has not answered.
    expect(
      await screen.findByText(
        /stays the account's password/,
        {},
        { timeout: 8000 }
      )
    ).toBeVisible();
  }, 15000);

  it("says why a change did not happen, and lets IT try again", async () => {
    api.status.mockResolvedValue(overview());
    api.change.mockResolvedValue(
      overview({
        latest: change({
          status: "failed",
          detail: "There is no local account named 'maria' on this device.",
        }),
      })
    );
    const { user } = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    await user.click(await screen.findByRole("combobox", { name: "Account" }));
    await user.click(await screen.findByText("maria"));
    await user.click(screen.getByRole("button", { name: "Change password" }));

    expect(await screen.findByText(/was not changed/)).toBeVisible();
    expect(screen.getByText(/There is no local account named/)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(
      screen.getByRole("combobox", { name: "Account" })
    ).toBeInTheDocument();
  });

  it("opens on the form, with a word about the last try, when that one failed or was canceled", async () => {
    api.status.mockResolvedValue(
      overview({
        latest: change({
          status: "canceled",
          detail: "The run was canceled in Fleet before the device got it.",
        }),
      })
    );
    render(<ChangePasswordModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByText(/The last change asked for here/)
    ).toBeVisible();
    expect(
      screen.getByRole("combobox", { name: "Account" })
    ).toBeInTheDocument();
  });

  it("opens on the form when the last password is no longer kept", async () => {
    api.status.mockResolvedValue(
      overview({ latest: change({ status: "expired" }) })
    );
    render(<ChangePasswordModal host={host} onExit={jest.fn()} />);
    expect(
      await screen.findByRole("combobox", { name: "Account" })
    ).toBeInTheDocument();
    expect(screen.queryByText(/was not changed/)).not.toBeInTheDocument();
  });

  it("warns that an offline device changes the password later", async () => {
    api.status.mockResolvedValue(overview());
    render(
      <ChangePasswordModal
        host={{ ...host, status: "offline" }}
        onExit={jest.fn()}
      />
    );
    expect(await screen.findByText(/This device is offline/)).toBeVisible();
  });

  it("cannot be used without an escrow key, without accounts, or on a Mac", async () => {
    api.status.mockResolvedValue(overview({ configured: false }));
    const first = render(
      <ChangePasswordModal host={host} onExit={jest.fn()} />
    );
    expect(await screen.findByText(/has no escrow key/)).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Change password" })
    ).toBeDisabled();
    first.unmount();

    api.status.mockResolvedValue(overview({ accounts: [] }));
    const second = render(
      <ChangePasswordModal host={{ ...host, id: 8 }} onExit={jest.fn()} />
    );
    expect(
      await screen.findByText(/has not reported any local account/)
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Change password" })
    ).toBeDisabled();
    second.unmount();

    api.status.mockResolvedValue(overview({ supported: false, accounts: [] }));
    render(
      <ChangePasswordModal host={{ ...host, id: 9 }} onExit={jest.fn()} />
    );
    expect(
      await screen.findByText(/only available for Windows devices/)
    ).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Change password" })
    ).not.toBeInTheDocument();
  });
});
