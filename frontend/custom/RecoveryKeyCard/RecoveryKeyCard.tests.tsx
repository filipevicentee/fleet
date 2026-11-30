// CUSTOM: recoverykeys
import { act, screen, waitFor } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";
import { stringToClipboard } from "utilities/copy_text";

import customRecoveryKeyAPI from "./customRecoveryKeyAPI";
import RecoveryKeyCard, { AUTO_HIDE_MS } from "./RecoveryKeyCard";

jest.mock("./customRecoveryKeyAPI");
jest.mock("utilities/copy_text");

const mockedAPI = customRecoveryKeyAPI as jest.Mocked<
  typeof customRecoveryKeyAPI
>;
const mockedCopy = stringToClipboard as jest.Mock;

const KEY = "111111-222222-333333-444444-555555-666666-777777-888888";
const host = { id: 7, platform: "windows" };
const status = {
  host_id: 7,
  configured: true,
  available: true,
  recovery_key_id: "{AAAAAAAA-1111-2222-3333-444444444444}",
  volume: "C:",
  escrowed_at: "2026-11-23T12:00:00Z",
};
const reveal = {
  host_id: 7,
  recovery_key_id: status.recovery_key_id,
  recovery_password: KEY,
  volume: "C:",
  escrowed_at: status.escrowed_at,
};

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
    mockedAPI.reveal.mockResolvedValue(reveal);
    mockedCopy.mockResolvedValue(undefined);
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

    expect(await screen.findByText(status.recovery_key_id)).toBeVisible();
    const value = screen.getByTestId("recovery-key-value");
    expect(value).toHaveStyle({ filter: "blur(5px)" });
    expect(value).not.toHaveTextContent(KEY);
    expect(screen.getByText("Never")).toBeVisible();
    expect(mockedAPI.reveal).not.toHaveBeenCalled();
  });

  it("has no Show or Copy button for observers", async () => {
    renderAs("observer")(<RecoveryKeyCard host={host} />);
    await screen.findByText(status.recovery_key_id);
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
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
      const { user } = createCustomRenderer({
        withBackendMock: true,
        context: { app: { isGlobalAdmin: true } },
      })(<RecoveryKeyCard host={host} />);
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

  it("explains when no key has been escrowed", async () => {
    mockedAPI.getStatus.mockResolvedValue({
      host_id: 7,
      configured: true,
      available: false,
    });
    renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(
      await screen.findByText(/No recovery key has been escrowed/)
    ).toBeVisible();
    // The case that looks like a bug: both BitLocker policies pass, yet no key is here.
    expect(
      screen.getByText(/deleted from Fleet and added again/)
    ).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("has no buttons when the server has no escrow key", async () => {
    mockedAPI.getStatus.mockResolvedValue({ ...status, configured: false });
    renderAs("admin")(<RecoveryKeyCard host={host} />);
    expect(await screen.findByText(/has no escrow key/)).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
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
});
