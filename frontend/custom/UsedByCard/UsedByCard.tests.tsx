// CUSTOM: usedby
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { IHostEndUser } from "interfaces/host";
import { createCustomRenderer } from "test/test-utils";

import customUsedByAPI from "./customUsedByAPI";
import UsedByCard, { getUsedByEmail } from "./UsedByCard";

jest.mock("./customUsedByAPI");
const mockedAPI = customUsedByAPI as jest.Mocked<typeof customUsedByAPI>;

const endUsers = (
  emails: Array<{ email: string; source: string }>
): IHostEndUser[] => [{ idp_info_updated_at: null, other_emails: emails }];

const withUsedBy = endUsers([
  { email: "someone@gmail.com", source: "google_chrome_profiles" },
  { email: "ana@indiecampers.com", source: "custom" },
]);

describe("UsedByCard", () => {
  const render = createCustomRenderer({ withBackendMock: true });

  beforeEach(() => jest.resetAllMocks());

  it("picks only the custom email as Used by", () => {
    expect(getUsedByEmail(withUsedBy)).toBe("ana@indiecampers.com");
    expect(
      getUsedByEmail(
        endUsers([{ email: "x@gmail.com", source: "google_chrome_profiles" }])
      )
    ).toBe("");
    expect(getUsedByEmail([])).toBe("");
  });

  it("shows only the Used by email, without Fleet's IdP fields", () => {
    render(<UsedByCard hostId={7} endUsers={withUsedBy} />);
    expect(screen.getByText("Used by")).toBeVisible();
    expect(screen.getByText("ana@indiecampers.com")).toBeVisible();
    expect(screen.queryByText(/IdP/)).not.toBeInTheDocument();
    expect(screen.queryByText("someone@gmail.com")).not.toBeInTheDocument();
  });

  it("is read-only without write access or a host id", () => {
    render(<UsedByCard hostId={7} endUsers={withUsedBy} />);
    expect(
      screen.queryByRole("button", { name: /user/i })
    ).not.toBeInTheDocument();

    render(<UsedByCard canWriteEndUser endUsers={withUsedBy} />);
    expect(
      screen.queryByRole("button", { name: /user/i })
    ).not.toBeInTheDocument();
  });

  it("adds an email, and does not accept an empty one when there is nothing to remove", async () => {
    mockedAPI.setUsedBy.mockResolvedValue({});
    const { user } = render(
      <UsedByCard hostId={7} canWriteEndUser endUsers={[]} />
    );

    await user.click(screen.getByRole("button", { name: /Add user/ }));
    expect(screen.queryByText(/Leave empty to remove/)).not.toBeInTheDocument();
    // Fleet shows a field's error in place of its label, so find the field first.
    const input = screen.getByRole("textbox", { name: "Email" });
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Enter an email")).toBeVisible();
    expect(mockedAPI.removeUsedBy).not.toHaveBeenCalled();

    await user.type(input, " joao@indiecampers.com ");
    await user.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(mockedAPI.setUsedBy).toHaveBeenCalledWith(
        7,
        "joao@indiecampers.com"
      )
    );
  });

  it("rejects an invalid email", async () => {
    const { user } = render(
      <UsedByCard hostId={7} canWriteEndUser endUsers={withUsedBy} />
    );
    await user.click(screen.getByRole("button", { name: /Edit user/ }));
    const input = screen.getByRole("textbox", { name: "Email" });
    expect(input).toHaveValue("ana@indiecampers.com");

    await user.clear(input);
    await user.type(input, "not-an-email");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Enter a valid email")).toBeVisible();
    expect(mockedAPI.setUsedBy).not.toHaveBeenCalled();
    expect(mockedAPI.removeUsedBy).not.toHaveBeenCalled();
  });

  it("removes the email when the field is saved empty", async () => {
    mockedAPI.removeUsedBy.mockResolvedValue({});
    const { user } = render(
      <UsedByCard hostId={7} canWriteEndUser endUsers={withUsedBy} />
    );
    await user.click(screen.getByRole("button", { name: /Edit user/ }));
    expect(screen.getByText(/Leave empty to remove/)).toBeVisible();

    await user.clear(screen.getByRole("textbox", { name: "Email" }));
    await user.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() => expect(mockedAPI.removeUsedBy).toHaveBeenCalledWith(7));
    expect(mockedAPI.setUsedBy).not.toHaveBeenCalled();
    // The dialog closes once it is done.
    await waitFor(() =>
      expect(screen.queryByRole("textbox")).not.toBeInTheDocument()
    );
  });

  it("keeps Fleet's My device button", () => {
    render(<UsedByCard endUsers={[]} canViewMyDeviceLink />);
    expect(screen.getByRole("button", { name: "My device" })).toBeVisible();
  });
});
