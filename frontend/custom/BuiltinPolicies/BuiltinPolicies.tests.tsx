// CUSTOM: builtinpolicies
import { act, screen, waitFor } from "@testing-library/react";
import { noop } from "lodash";
import React from "react";
import { browserHistory } from "react-router";

import createMockPolicy from "__mocks__/policyMock";
import createMockUser from "__mocks__/userMock";
import PoliciesTable from "pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTable";
import { createCustomRenderer, createMockRouter } from "test/test-utils";

import { forgetBuiltinPolicies, publishBuiltinPolicies } from "./BuiltinMarks";
import BuiltinPoliciesPage from "./BuiltinPoliciesPage";
import customBuiltinPoliciesAPI, {
  ICustomBuiltinPolicies,
} from "./customBuiltinPoliciesAPI";
import { BUILTIN_POLICIES_PATH } from "./paths";

import {
  BuiltinPoliciesButton,
  BuiltinPolicyNote,
  BuiltinPolicyTag,
  useIsBuiltinPolicy,
} from ".";

jest.mock("./customBuiltinPoliciesAPI");

const api = customBuiltinPoliciesAPI as jest.Mocked<
  typeof customBuiltinPoliciesAPI
>;

const overview = (
  enabled: boolean,
  canEdit = true
): ICustomBuiltinPolicies => ({
  sets: [
    {
      key: "bitlocker",
      name: "BitLocker",
      description: "Checks that the Windows drive is encrypted.",
      enabled,
      updated_by: enabled ? "it@example.com" : undefined,
      updated_at: enabled ? "2026-12-07T10:00:00Z" : undefined,
      policies: [
        {
          key: "bitlocker-on",
          name: "BitLocker is on (C:)",
          platform: "windows",
          description: "The Windows drive is encrypted and protected.",
          query: "SELECT 1;",
          on_failure: 'Run the script "BitLocker"',
          policy_id: enabled ? 21 : undefined,
        },
        {
          key: "bitlocker-key-stored",
          name: "Recovery key is stored in Fleet (C:)",
          platform: "windows",
          description: "Fleet holds the recovery key of the drive.",
          query: "SELECT 2;",
          on_failure: 'Run the script "BitLocker"',
          policy_id: enabled ? 22 : undefined,
        },
      ],
    },
  ],
  policy_ids: enabled ? [21, 22] : [],
  can_edit: canEdit,
});

const render = createCustomRenderer({ withBackendMock: true });
const adminRender = createCustomRenderer({
  withBackendMock: true,
  context: { app: { isGlobalAdmin: true, currentUser: createMockUser() } },
});

/** What the Policies table does with a row's checkbox. */
const RowCheckbox = ({ policyId }: { policyId: number }) =>
  useIsBuiltinPolicy(policyId) ? null : <input type="checkbox" />;

describe("built-in policies", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    forgetBuiltinPolicies();
    api.overview.mockResolvedValue(overview(false));
  });

  it("lists each set with its policies, off, and what a failing device gets", async () => {
    render(<BuiltinPoliciesPage />);

    expect(
      await screen.findByRole("heading", { name: "BitLocker" })
    ).toBeInTheDocument();
    expect(screen.getByText("BitLocker is on (C:)")).toBeInTheDocument();
    expect(
      screen.getByText("Recovery key is stored in Fleet (C:)")
    ).toBeInTheDocument();
    expect(screen.getAllByText('Run the script "BitLocker"')).toHaveLength(2);
    expect(
      screen.getByRole("switch", { name: "BitLocker policies" })
    ).toHaveAttribute("aria-checked", "false");
    // Off: there is no policy in Fleet to link to, and nothing to edit anywhere.
    expect(screen.getByText("BitLocker is on (C:)").closest("a")).toBeNull();
    expect(
      screen.queryByRole("button", { name: /edit|delete|add/i })
    ).toBeNull();
  });

  it("turns a set on at once and says where its policies are", async () => {
    api.setEnabled.mockResolvedValue(overview(true));
    const { user } = render(<BuiltinPoliciesPage />);

    await user.click(
      await screen.findByRole("switch", { name: "BitLocker policies" })
    );

    await waitFor(() =>
      expect(api.setEnabled).toHaveBeenCalledWith("bitlocker", true)
    );
    // On: each policy leads to its page in Fleet.
    await waitFor(() =>
      expect(
        screen.getByText("BitLocker is on (C:)").closest("a")
      ).not.toBeNull()
    );
    expect(
      screen.getByRole("switch", { name: "BitLocker policies" })
    ).toHaveAttribute("aria-checked", "true");
    expect(screen.getByText(/Turned on by it@example.com/)).toBeInTheDocument();
  });

  it("asks before turning a set off, and names what goes", async () => {
    api.overview.mockResolvedValue(overview(true));
    api.setEnabled.mockResolvedValue(overview(false));
    const { user } = render(<BuiltinPoliciesPage />);

    await user.click(
      await screen.findByRole("switch", { name: "BitLocker policies" })
    );

    expect(api.setEnabled).not.toHaveBeenCalled();
    expect(
      await screen.findByText(/These 2 policies are deleted/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Nothing changes on the devices/)
    ).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.setEnabled).not.toHaveBeenCalled();
    expect(screen.queryByText(/These 2 policies are deleted/)).toBeNull();

    await user.click(
      screen.getByRole("switch", { name: "BitLocker policies" })
    );
    await user.click(await screen.findByRole("button", { name: "Turn off" }));

    await waitFor(() =>
      expect(api.setEnabled).toHaveBeenCalledWith("bitlocker", false)
    );
    await waitFor(() =>
      expect(
        screen.getByRole("switch", { name: "BitLocker policies" })
      ).toHaveAttribute("aria-checked", "false")
    );
  });

  it("shows the sets to someone who may not switch them, with the switch off limits", async () => {
    api.overview.mockResolvedValue(overview(true, false));
    const { user } = render(<BuiltinPoliciesPage />);

    const toggle = await screen.findByRole("switch", {
      name: "BitLocker policies",
    });
    await user.click(toggle);

    expect(api.setEnabled).not.toHaveBeenCalled();
    expect(screen.queryByText(/are deleted/)).toBeNull();
  });

  it("says so when the list cannot be loaded", async () => {
    api.overview.mockRejectedValue(new Error("no"));
    render(<BuiltinPoliciesPage />);

    expect(
      await screen.findByText("The built-in policies could not be loaded.")
    ).toBeInTheDocument();
  });

  it("marks built-in policies on Fleet's screens and takes their checkbox away", async () => {
    api.overview.mockResolvedValue(overview(true));
    render(
      <>
        <div data-testid="builtin">
          <BuiltinPolicyTag policyId={21} />
          <RowCheckbox policyId={21} />
        </div>
        <div data-testid="ordinary">
          <BuiltinPolicyTag policyId={5} />
          <BuiltinPolicyNote policyId={null} />
          <RowCheckbox policyId={5} />
        </div>
      </>
    );

    const builtin = await screen.findByTestId("builtin");
    await waitFor(() => expect(builtin).toHaveTextContent("Built-in"));
    expect(builtin.querySelector("input")).toBeNull();

    const ordinary = screen.getByTestId("ordinary");
    expect(ordinary).not.toHaveTextContent("Built-in");
    expect(ordinary.querySelector("input")).not.toBeNull();
  });

  it("needs no query cache around it (Fleet's own table tests have none)", async () => {
    api.overview.mockResolvedValue(overview(true));
    const { render: plainRender } = jest.requireActual(
      "@testing-library/react"
    );
    plainRender(
      <div data-testid="row">
        <BuiltinPolicyTag policyId={22} />
        <RowCheckbox policyId={22} />
      </div>
    );

    const row = screen.getByTestId("row");
    await waitFor(() => expect(row).toHaveTextContent("Built-in"));
    expect(row.querySelector("input")).toBeNull();
  });

  it("tells the marks at once when a set is turned off", async () => {
    api.overview.mockResolvedValue(overview(true));
    api.setEnabled.mockResolvedValue(overview(false));
    const { user } = render(
      <>
        <div data-testid="row">
          <BuiltinPolicyTag policyId={21} />
        </div>
        <BuiltinPoliciesPage />
      </>
    );
    const row = screen.getByTestId("row");
    await waitFor(() => expect(row).toHaveTextContent("Built-in"));

    await user.click(
      await screen.findByRole("switch", { name: "BitLocker policies" })
    );
    await user.click(await screen.findByRole("button", { name: "Turn off" }));

    await waitFor(() => expect(row).not.toHaveTextContent("Built-in"));
  });

  it("gives a built-in policy no checkbox in Fleet's Policies table, and leaves it out of select all", async () => {
    api.overview.mockResolvedValue(overview(true));
    const onDelete = jest.fn();
    const policiesList = [
      createMockPolicy({ id: 21, name: "BitLocker is on (C:)" }),
      createMockPolicy({ id: 5, name: "Firewall is on" }),
      createMockPolicy({ id: 6, name: "Screen lock" }),
    ];
    const { user } = adminRender(
      <PoliciesTable
        policiesList={policiesList}
        isLoading={false}
        onDeletePoliciesClick={onDelete}
        onAddPolicyClick={noop}
        currentTeam={{ id: -1, name: "All fleets" }}
        searchQuery=""
        page={0}
        onQueryChange={noop}
        router={createMockRouter()}
        renderPoliciesCount={() => null}
        canAddOrDeletePolicies
        hasPoliciesToDelete
        count={policiesList.length}
      />
    );

    expect(await screen.findByText("Built-in")).toBeInTheDocument();
    // The header's, and one for each of the two ordinary policies.
    await waitFor(() =>
      expect(screen.getAllByRole("checkbox")).toHaveLength(3)
    );

    await user.click(screen.getAllByRole("checkbox")[0]);
    await user.click(await screen.findByRole("button", { name: "Delete" }));

    expect(onDelete).toHaveBeenCalledTimes(1);
    expect([...onDelete.mock.calls[0][0]].sort()).toEqual([5, 6]);
  });

  it("offers nothing to select when every policy on the page is built-in", async () => {
    api.overview.mockResolvedValue(overview(true));
    const policiesList = [
      createMockPolicy({ id: 21, name: "BitLocker is on (C:)" }),
      createMockPolicy({
        id: 22,
        name: "Recovery key is stored in Fleet (C:)",
      }),
    ];
    adminRender(
      <PoliciesTable
        policiesList={policiesList}
        isLoading={false}
        onDeletePoliciesClick={noop}
        onAddPolicyClick={noop}
        currentTeam={{ id: -1, name: "All fleets" }}
        searchQuery=""
        page={0}
        onQueryChange={noop}
        router={createMockRouter()}
        renderPoliciesCount={() => null}
        canAddOrDeletePolicies
        hasPoliciesToDelete
        count={policiesList.length}
      />
    );

    await waitFor(() =>
      expect(screen.getAllByText("Built-in")).toHaveLength(2)
    );
    const boxes = screen.getAllByRole("checkbox");
    expect(boxes).toHaveLength(1);
    expect(boxes[0]).toHaveAttribute("aria-disabled", "true");
  });

  it("does not let a slow, older answer undo what the page just saved", async () => {
    let answerLate: (value: ICustomBuiltinPolicies) => void = noop;
    api.overview.mockReturnValue(
      new Promise((resolve) => {
        answerLate = resolve;
      })
    );
    render(
      <div data-testid="row">
        <BuiltinPolicyTag policyId={21} />
      </div>
    );
    await waitFor(() => expect(api.overview).toHaveBeenCalled());

    act(() => publishBuiltinPolicies(overview(false)));
    await act(async () => answerLate(overview(true)));

    expect(screen.getByTestId("row")).not.toHaveTextContent("Built-in");
  });

  it("leaves every policy as it is when the list is not known", async () => {
    api.overview.mockRejectedValue(new Error("no"));
    render(
      <div data-testid="row">
        <BuiltinPolicyTag policyId={21} />
        <RowCheckbox policyId={21} />
      </div>
    );

    await waitFor(() => expect(api.overview).toHaveBeenCalled());
    const row = screen.getByTestId("row");
    expect(row).not.toHaveTextContent("Built-in");
    expect(row.querySelector("input")).not.toBeNull();
  });

  it("leads from the Policies page to the Built-in policies page", async () => {
    const push = jest
      .spyOn(browserHistory, "push")
      .mockImplementation(jest.fn());
    const { user } = render(<BuiltinPoliciesButton />);

    await user.click(screen.getByRole("button", { name: "Built-in policies" }));

    expect(push).toHaveBeenCalledWith(BUILTIN_POLICIES_PATH);
    push.mockRestore();
  });
});
