// CUSTOM: groups

import { act, render, screen, waitFor } from "@testing-library/react";
import React from "react";

import globalPoliciesAPI from "services/entities/global_policies";
import hostsAPI from "services/entities/hosts";
import { createCustomRenderer } from "test/test-utils";

import customGroupsAPI from "./customGroupsAPI";
import { groupHostsPath } from "./GroupCells";
import { platformText, secretHint } from "./GroupsPage";

import GroupsPage, {
  addHostGroupAction,
  HostGroupCell,
  HostGroupFilter,
  HostGroupPicker,
  PolicyGroupsCell,
  useHostSearchFromUrl,
  withHostGroupAction,
} from ".";

jest.mock("./customGroupsAPI", () => ({
  __esModule: true,
  ...jest.requireActual("./customGroupsAPI"),
  default: {
    list: jest.fn(),
    assignments: jest.fn(),
    get: jest.fn(),
    create: jest.fn(),
    modify: jest.fn(),
    destroy: jest.fn(),
    setPolicies: jest.fn(),
    addHosts: jest.fn(),
    setHostGroup: jest.fn(),
    enrollSecrets: jest.fn(),
    setEnrollSecret: jest.fn(),
  },
}));
jest.mock("services/entities/global_policies");
jest.mock("services/entities/hosts");
const api = customGroupsAPI as jest.Mocked<typeof customGroupsAPI>;
const policiesAPI = globalPoliciesAPI as jest.Mocked<typeof globalPoliciesAPI>;
const mockedHostsAPI = hostsAPI as jest.Mocked<typeof hostsAPI>;

const groups = [
  {
    id: 1,
    name: "Depot devices",
    description: "",
    host_count: 1,
    policy_count: 2,
  },
  {
    id: 2,
    name: "Office devices",
    description: "Laptops",
    host_count: 0,
    policy_count: 1,
  },
];
const depot = {
  ...groups[0],
  policy_ids: [10, 11],
  hosts: [
    {
      id: 7,
      display_name: "PC-1",
      hostname: "desktop-1",
      platform: "windows",
      hardware_serial: "SER1",
    },
  ],
};
const router = { push: jest.fn() } as any; // eslint-disable-line @typescript-eslint/no-explicit-any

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

describe("device groups", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    api.list.mockResolvedValue({ groups });
    api.assignments.mockResolvedValue({
      host_groups: { "7": 1 },
      policy_groups: { "10": [1], "11": [1, 2] },
    });
    api.get.mockResolvedValue({ group: depot });
    policiesAPI.loadAll.mockResolvedValue({
      policies: [
        { id: 10, name: "Chrome does not save cards", platform: "windows" },
        { id: 11, name: "Disk is encrypted", platform: "windows,darwin" },
        { id: 12, name: "Firewall is on", platform: "" },
      ],
    } as any); // eslint-disable-line @typescript-eslint/no-explicit-any
    mockedHostsAPI.loadHosts.mockResolvedValue({ hosts: [] } as any); // eslint-disable-line @typescript-eslint/no-explicit-any
    api.enrollSecrets.mockResolvedValue({
      enroll_secrets: [
        {
          id: "id-depot",
          secret: "DEPOTsecretvalue0000000000000000",
          created_at: "2026-11-24T10:00:00Z",
          group_id: null,
        },
        {
          id: "id-office",
          secret: "OFFICEsecretvalue000000000000000",
          created_at: "2026-11-25T10:00:00Z",
          group_id: 2,
        },
      ],
    });
  });

  it("names the platforms a policy targets", () => {
    expect(platformText("windows,darwin")).toBe("Windows, macOS");
    expect(platformText("")).toBe("All platforms");
  });

  it("shows a host's group in the hosts list, and nothing for a host without one", async () => {
    renderAs("observer")(
      <>
        <HostGroupCell hostId={7} />
        <HostGroupCell hostId={8} />
      </>
    );
    const link = await screen.findByText("Depot devices");
    expect(link).toHaveAttribute("title", "Show the devices in Depot devices");
    expect(groupHostsPath("Depot devices")).toBe(
      "/hosts/manage?query=group%3ADepot%20devices"
    );
    expect(screen.getByText("---")).toBeInTheDocument();
  });

  it("shows a policy's groups, or that it applies to all devices", async () => {
    renderAs("observer")(
      <>
        <PolicyGroupsCell policyId={11} />
        <PolicyGroupsCell policyId={12} />
      </>
    );
    expect(
      await screen.findByText("Depot devices, Office devices")
    ).toBeInTheDocument();
    expect(screen.getByText("All devices")).toBeInTheDocument();
  });

  it("adds Change group to the host's Actions, first, only for those who may change it", () => {
    const options = [{ label: "Delete", value: "delete", disabled: false }];
    addHostGroupAction(options, false);
    expect(options).toHaveLength(1);
    addHostGroupAction(options, true);
    addHostGroupAction(options, true);
    expect(options.map((o) => o.label)).toEqual(["Change group", "Delete"]);
  });

  it("opens the dialog from the Actions dropdown and passes every other action on to Fleet", async () => {
    api.setHostGroup.mockResolvedValue({ host_id: 7, group: null });
    const fleetHandler = jest.fn();
    const onChange = withHostGroupAction(fleetHandler);
    const { user } = renderAs("maintainer")(
      <HostGroupPicker host={{ id: 7 }} />
    );
    expect(await screen.findByText("Depot devices")).toBeInTheDocument();
    expect(screen.queryByLabelText("Group")).not.toBeInTheDocument();

    onChange("delete");
    expect(fleetHandler).toHaveBeenCalledWith("delete");
    expect(screen.queryByLabelText("Group")).not.toBeInTheDocument();

    act(() => onChange("customChangeGroup"));
    expect(fleetHandler).toHaveBeenCalledTimes(1);
    // The dialog uses Fleet's dropdown and starts on the host's current group.
    const dropdown = await screen.findByRole("combobox", { name: "Group" });
    expect(screen.getAllByText("Depot devices")).toHaveLength(2); // header + selected option
    await user.click(dropdown);
    await user.click(await screen.findByText("No group"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.setHostGroup).toHaveBeenCalledWith(7, null));
  });

  it("shows the group read-only to observers and nothing on the end-user page", async () => {
    renderAs("observer")(<HostGroupPicker host={{ id: 7 }} />);
    expect(await screen.findByText("Depot devices")).toBeInTheDocument();
    act(() => withHostGroupAction(jest.fn())("customChangeGroup"));
    expect(screen.queryByLabelText("Group")).not.toBeInTheDocument();

    renderAs("admin")(<HostGroupPicker host={{ id: 8 }} deviceUser />);
    expect(api.list).toHaveBeenCalledTimes(1);
  });

  it("lists the groups, with Add group only for those who can manage them", async () => {
    renderAs("observer")(<GroupsPage router={router} params={{}} />);
    expect(await screen.findByText("Office devices")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Add group" })
    ).not.toBeInTheDocument();
  });

  it("creates a group and refuses an empty name", async () => {
    api.create.mockResolvedValue({ group: { ...depot, id: 3, name: "Vans" } });
    const { user } = renderAs("admin")(
      <GroupsPage router={router} params={{}} />
    );
    await user.click(await screen.findByRole("button", { name: "Add group" }));
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(api.create).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText(/name/i), "  Vans ");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.create).toHaveBeenCalledWith("Vans", ""));
    await waitFor(() => expect(router.push).toHaveBeenCalledWith("/groups/3"));
  });

  it("saves the ticked policies, and asks first when a policy would apply to every device", async () => {
    api.setPolicies.mockResolvedValue({ group: depot });
    const { user } = renderAs("admin")(
      <GroupsPage router={router} params={{ group_id: "1" }} />
    );
    // Policy 10 is only in this group: unticking it makes it apply to everyone.
    await user.click(
      await screen.findByRole("checkbox", {
        name: "Chrome does not save cards",
      })
    );
    await user.click(screen.getByRole("button", { name: "Save policies" }));
    expect(api.setPolicies).not.toHaveBeenCalled();
    expect(screen.getByText("Apply to all devices?")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Save anyway" }));
    await waitFor(() => expect(api.setPolicies).toHaveBeenCalledWith(1, [11]));
  });

  it("does not offer to delete a group that still has policies", async () => {
    const { user } = renderAs("admin")(
      <GroupsPage router={router} params={{ group_id: "1" }} />
    );
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    expect(screen.getByText(/still has 2 policies/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Delete" })).toHaveLength(1);
    expect(api.destroy).not.toHaveBeenCalled();
  });

  it("links an enroll secret to the group, and does not offer one another group uses", async () => {
    api.setEnrollSecret.mockResolvedValue({ group: depot });
    const { user } = renderAs("admin")(
      <GroupsPage router={router} params={{ group_id: "1" }} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Enroll secret" })
    );
    const dropdown = await screen.findByRole("combobox", {
      name: "Enroll secret",
    });
    // Nothing is linked yet, so there is nothing to save and no secret on show.
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();
    expect(screen.queryByLabelText("Secret")).not.toBeInTheDocument();

    await user.click(dropdown);
    // Secrets are named by their first characters only.
    expect(screen.getByText("Already used by Office devices")).toBeVisible();
    await user.click(screen.getByText("OFFICE…"));
    expect(screen.getByRole("button", { name: "Save" })).toBeDisabled();

    await user.click(dropdown);
    expect(screen.getByText("Added November 24, 2026")).toBeVisible();
    await user.click(await screen.findByText("DEPOTs…"));
    // The full secret is there to copy, hidden like in Fleet's own dialog.
    expect(screen.getByLabelText("Secret")).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("Secret")).toHaveValue(
      "DEPOTsecretvalue0000000000000000"
    );
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(api.setEnrollSecret).toHaveBeenCalledWith(1, "id-depot")
    );
  });

  it("removes a group's enroll secret", async () => {
    api.setEnrollSecret.mockResolvedValue({ group: depot });
    api.get.mockResolvedValue({
      group: { ...depot, id: 2, name: "Office devices", policy_ids: [11] },
    });
    const { user } = renderAs("maintainer")(
      <GroupsPage router={router} params={{ group_id: "2" }} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Enroll secret" })
    );
    // Opens on the secret that is linked now.
    expect(await screen.findByLabelText("Secret")).toHaveValue(
      "OFFICEsecretvalue000000000000000"
    );
    await user.click(screen.getByRole("combobox", { name: "Enroll secret" }));
    await user.click(await screen.findByText("No enroll secret"));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(api.setEnrollSecret).toHaveBeenCalledWith(2, null)
    );
  });

  it("keeps enroll secrets away from observers and marks linked groups in the list", async () => {
    expect(secretHint("DEPOTsecretvalue0000000000000000")).toBe("DEPOTs…");
    expect(secretHint("short")).toBe("••••••");

    api.list.mockResolvedValue({
      groups: [{ ...groups[0], has_enroll_secret: true }, groups[1]],
    });
    renderAs("observer")(<GroupsPage router={router} params={{}} />);
    expect(await screen.findByText("Linked")).toBeInTheDocument();
    expect(screen.getAllByText("Linked")).toHaveLength(1);

    renderAs("observer")(
      <GroupsPage router={router} params={{ group_id: "1" }} />
    );
    expect(await screen.findByText("PC-1")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Enroll secret" })
    ).not.toBeInTheDocument();
    expect(api.enrollSecrets).not.toHaveBeenCalled();
  });

  it("filters the hosts page by group, by no group, and back to all", async () => {
    const hostsRouter = { replace: jest.fn() } as any; // eslint-disable-line @typescript-eslint/no-explicit-any
    const location = {
      pathname: "/hosts/manage",
      query: { status: "online", page: 3, query: "laptop" },
    };
    const { user } = renderAs("observer")(
      <HostGroupFilter
        search="laptop"
        location={location}
        router={hostsRouter}
      />
    );
    // A plain text search is not a group filter.
    const dropdown = await screen.findByRole("combobox", {
      name: "Filter by group",
    });
    expect(screen.getByText("All groups")).toBeInTheDocument();

    await user.click(dropdown);
    await user.click(await screen.findByText("Depot devices"));
    // The other filters stay, the search becomes the group, and paging starts over.
    expect(hostsRouter.replace).toHaveBeenLastCalledWith({
      pathname: "/hosts/manage",
      query: { status: "online", page: 0, query: "group:Depot devices" },
    });

    await user.click(dropdown);
    await user.click(await screen.findByText("No group"));
    expect(hostsRouter.replace).toHaveBeenLastCalledWith({
      pathname: "/hosts/manage",
      query: { status: "online", page: 0, query: "group:" },
    });

    await user.click(dropdown);
    // "All groups" is also the value on show, so pick it from the open list.
    const allGroups = screen
      .getAllByTestId("dropdown-option")
      .find((option) => option.textContent === "All groups");
    await user.click(allGroups as HTMLElement);
    expect(hostsRouter.replace).toHaveBeenLastCalledWith({
      pathname: "/hosts/manage",
      query: { status: "online", page: 0, query: undefined },
    });
  });

  it("shows which group the hosts page is filtered by", async () => {
    const hostsRouter = { replace: jest.fn() } as any; // eslint-disable-line @typescript-eslint/no-explicit-any
    const location = { pathname: "/hosts/manage", query: {} };
    const { rerender } = renderAs("observer")(
      <HostGroupFilter
        search=" GROUP: office devices "
        location={location}
        router={hostsRouter}
      />
    );
    expect(await screen.findByText("Office devices")).toBeInTheDocument();
    rerender(
      <HostGroupFilter
        search="group:"
        location={location}
        router={hostsRouter}
      />
    );
    expect(await screen.findByText("No group")).toBeInTheDocument();
    // A group that does not exist filters nothing we can name.
    rerender(
      <HostGroupFilter
        search="group:Vans"
        location={location}
        router={hostsRouter}
      />
    );
    expect(await screen.findByText("All groups")).toBeInTheDocument();
  });

  it("offers no group filter while there are no groups", async () => {
    api.list.mockResolvedValue({ groups: [] });
    renderAs("admin")(
      <HostGroupFilter
        search=""
        location={{ pathname: "/hosts/manage", query: {} }}
        router={{ replace: jest.fn() } as any} // eslint-disable-line @typescript-eslint/no-explicit-any
      />
    );
    await waitFor(() => expect(api.list).toHaveBeenCalled());
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("follows a search that changed in the address bar, but not the page's own typing", () => {
    const setSearch = jest.fn();
    const Probe = ({ url, search }: { url?: string; search: string }) => (
      <span data-testid="key">
        {useHostSearchFromUrl(url, search, setSearch)}
      </span>
    );
    const key = () => screen.getByTestId("key").textContent;
    const { rerender } = render(<Probe url="laptop" search="laptop" />);
    expect(key()).toBe("0");

    // Typing in the search box: the page holds the new text before the address changes.
    rerender(<Probe url="laptop" search="lap" />);
    rerender(<Probe url="lap" search="lap" />);
    expect(setSearch).not.toHaveBeenCalled();
    expect(key()).toBe("0");

    // Our filter, or a link to a group's devices: only the address changed.
    rerender(<Probe url="group:Depot devices" search="lap" />);
    expect(setSearch).toHaveBeenLastCalledWith("group:Depot devices");
    expect(key()).toBe("1");

    // The search removed from the address clears the page's search too.
    rerender(<Probe url={undefined} search="group:Depot devices" />);
    expect(setSearch).toHaveBeenLastCalledWith("");
    expect(key()).toBe("2");
  });

  it("removes a device from the group", async () => {
    api.setHostGroup.mockResolvedValue({ host_id: 7, group: null });
    const { user } = renderAs("maintainer")(
      <GroupsPage router={router} params={{ group_id: "1" }} />
    );
    await user.click(
      await screen.findByRole("button", { name: "Remove PC-1 from the group" })
    );
    await waitFor(() => expect(api.setHostGroup).toHaveBeenCalledWith(7, null));
  });
});
