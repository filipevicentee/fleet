// CUSTOM: groups. The small pieces that show a group next to a host or a policy: the
// "Group" column of the hosts list, the group next to a host's name, and the groups of a
// policy. They all read one shared, cached list of assignments.
import React, { useContext, useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { Link } from "react-router";

import Button from "components/buttons/Button";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { IDropdownOption } from "interfaces/dropdownOption";
import { getErrorReason } from "interfaces/errors";
import PATHS from "router/paths";
import URL_PREFIX from "router/url_prefix";

import customGroupsAPI, {
  groupSearch,
  ICustomGroup,
  ICustomGroupAssignments,
} from "./customGroupsAPI";

const baseClass = "custom-groups";
const STALE_MS = 30 * 1000;

export const GROUPS_PATH = `${URL_PREFIX}/groups`;
export const groupPath = (id: number) => `${GROUPS_PATH}/${id}`;
export const groupHostsPath = (name: string) =>
  `${PATHS.MANAGE_HOSTS}?query=${encodeURIComponent(groupSearch(name))}`;

export const useGroups = (enabled = true) =>
  useQuery<{ groups: ICustomGroup[] }, Error, ICustomGroup[]>(
    ["custom-groups"],
    () => customGroupsAPI.list(),
    {
      select: (data) => data.groups,
      staleTime: STALE_MS,
      retry: false,
      refetchOnWindowFocus: false,
      enabled,
    }
  );

export const useGroupAssignments = (enabled = true) =>
  useQuery<ICustomGroupAssignments, Error>(
    ["custom-group-assignments"],
    () => customGroupsAPI.assignments(),
    { staleTime: STALE_MS, retry: false, refetchOnWindowFocus: false, enabled }
  );

/** Keeps a problem in one of our small pieces from breaking the Fleet screen around it. */
export class Quiet extends React.Component<
  { children: React.ReactNode },
  { failed: boolean }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    const { failed } = this.state;
    const { children } = this.props;
    return failed ? null : children;
  }
}

const HostGroupCellInner = ({ hostId }: { hostId: number }) => {
  const { data: groups } = useGroups();
  const { data: assignments } = useGroupAssignments();
  const groupId = assignments?.host_groups?.[String(hostId)];
  const group = groups?.find((g) => g.id === groupId);
  if (!group) return <span className="text-muted">---</span>;
  return (
    <Link
      className={`${baseClass}__cell-link`}
      to={groupHostsPath(group.name)}
      title={`Show the devices in ${group.name}`}
    >
      {group.name}
    </Link>
  );
};

/** Hosts list cell: the host's group, linking to the hosts of that group. */
export const HostGroupCell = (props: { hostId: number }) => (
  <Quiet>
    <HostGroupCellInner {...props} />
  </Quiet>
);

const PolicyGroupsCellInner = ({ policyId }: { policyId: number }) => {
  const { data: groups } = useGroups();
  const { data: assignments } = useGroupAssignments();
  const ids = assignments?.policy_groups?.[String(policyId)] ?? [];
  const names = (groups ?? [])
    .filter((g) => ids.includes(g.id))
    .map((g) => g.name);
  if (!names.length) return <span className="text-muted">All devices</span>;
  return <span>{names.join(", ")}</span>;
};

const HOST_GROUP_ACTION = "customChangeGroup";
const groupDialogListeners = new Set<() => void>();

/** Hooked into the host page's Actions dropdown: puts "Change group" first, for those who may change it. */
export const addHostGroupAction = (
  options: IDropdownOption[],
  canEdit: boolean
) => {
  if (canEdit && !options.some((o) => o.value === HOST_GROUP_ACTION)) {
    options.unshift({
      label: "Change group",
      value: HOST_GROUP_ACTION,
      disabled: false,
    });
  }
};

/** Hooked into the same dropdown: our action opens our dialog, every other action goes on to Fleet. */
export const withHostGroupAction = (onSelect: (value: string) => void) => (
  value: string
) => {
  if (value === HOST_GROUP_ACTION) groupDialogListeners.forEach((l) => l());
  else onSelect(value);
};

interface IHostGroupPickerProps {
  /** The host as shown in the host header (`summaryData`). */
  host: { id: number };
  deviceUser?: boolean;
}

/** Policies list cell: the groups a policy belongs to. */
export const PolicyGroupsCell = (props: { policyId: number }) => (
  <Quiet>
    <PolicyGroupsCellInner {...props} />
  </Quiet>
);

const HostGroupPickerInner = ({ host, deviceUser }: IHostGroupPickerProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const queryClient = useQueryClient();
  const hostId = host?.id;
  const enabled = !deviceUser && !!hostId;
  const { data: groups } = useGroups(enabled);
  const { data: assignments } = useGroupAssignments(enabled);
  const [isOpen, setIsOpen] = useState(false);
  // null until the user picks something: the dialog then shows the host's current group.
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    if (!enabled) return undefined;
    const open = () => setIsOpen(true);
    groupDialogListeners.add(open);
    return () => {
      groupDialogListeners.delete(open);
    };
  }, [enabled]);

  const close = () => {
    setIsOpen(false);
    setSelected(null);
  };

  const { mutate: save, isLoading: isSaving } = useMutation(
    (groupId: number | null) => customGroupsAPI.setHostGroup(hostId, groupId),
    {
      onSuccess: () => {
        notify.success(
          "Group updated. The device's policies follow at its next check-in."
        );
        queryClient.invalidateQueries(["custom-group-assignments"]);
        queryClient.invalidateQueries(["custom-groups"]);
        queryClient.invalidateQueries(["host", hostId]);
        close();
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) || "Couldn't change the group. Please try again.",
          { response: err }
        );
      },
    }
  );

  if (!enabled || !groups || !assignments) return null;
  const canEdit = !!(isGlobalAdmin || isGlobalMaintainer);
  const groupId = assignments.host_groups?.[String(hostId)];
  const group = groups.find((g) => g.id === groupId);
  const value = selected ?? (group ? String(group.id) : "");

  return (
    <>
      {group && (
        <span className={`${baseClass}__host-group`}>
          <Link to={groupPath(group.id)} title="Open this group">
            {group.name}
          </Link>
        </span>
      )}
      {isOpen && canEdit && (
        <Modal title="Change group" onExit={close}>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              save(value ? Number(value) : null);
            }}
          >
            <DropdownWrapper
              name="custom-host-group"
              label="Group"
              ariaLabel="Group"
              value={value}
              options={[
                { label: "No group", value: "" },
                ...groups.map((g) => ({
                  label: g.name,
                  value: String(g.id),
                  helpText: g.description || undefined,
                })),
              ]}
              onChange={(option) => setSelected(option?.value ?? "")}
              isDisabled={isSaving}
            />
            <p className={`${baseClass}__help`}>
              {groups.length
                ? "The device gets the policies of its group, plus the policies that belong to no group."
                : "There are no groups yet. Add one on the Groups page first."}
            </p>
            <div className="modal-cta-wrap">
              <Button type="submit" isLoading={isSaving} disabled={isSaving}>
                Save
              </Button>
              <Button variant="secondary" onClick={close} disabled={isSaving}>
                Cancel
              </Button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
};

/** Next to the host's name: its group. It also holds the "Change group" dialog, which is
 * opened from the host page's Actions dropdown. */
export const HostGroupPicker = (props: IHostGroupPickerProps) => (
  <Quiet>
    <HostGroupPickerInner {...props} />
  </Quiet>
);

/** Hosts list column, added to Fleet's column list by a hook in HostTableConfig.tsx. */
export const hostGroupColumn = {
  title: "Group",
  Header: "Group",
  id: "custom_group",
  disableSortBy: true,
  accessor: "id",
  Cell: (cellProps: { cell: { value: number } }) => (
    <HostGroupCell hostId={cellProps.cell.value} />
  ),
};

/** Policies list column, added by a hook in PoliciesTableConfig.tsx. */
export const policyGroupsColumn = {
  title: "Groups",
  Header: "Groups",
  id: "custom_groups",
  disableSortBy: true,
  accessor: "id",
  Cell: (cellProps: { row: { original: { id: number } } }) => (
    <PolicyGroupsCell policyId={cellProps.row.original.id} />
  ),
};
