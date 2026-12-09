/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: groups. The Groups page: the list of device groups, and for one group its
// policies (tick-list) and its devices. A policy that is ticked in no group applies to
// every device; that consequence is spelled out before it happens.

import { BuiltinPolicyTag } from "custom/BuiltinPolicies";
import React, { useContext, useEffect, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { InjectedRouter, Link } from "react-router";

import Button from "components/buttons/Button";
import DataError from "components/DataError";
import EmptyState from "components/EmptyState";
import Checkbox from "components/forms/fields/Checkbox";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import InputField from "components/forms/fields/InputField";
import InputFieldHiddenContent from "components/forms/fields/InputFieldHiddenContent";
import MainContent from "components/MainContent";
import Modal from "components/Modal";
import PageDescription from "components/PageDescription";
import Spinner from "components/Spinner";
import TableContainer from "components/TableContainer";
import HeaderCell from "components/TableContainer/DataTable/HeaderCell";
import LinkCell from "components/TableContainer/DataTable/LinkCell/LinkCell";
import PlatformCell from "components/TableContainer/DataTable/PlatformCell";
import TextCell from "components/TableContainer/DataTable/TextCell";
import TableCount from "components/TableContainer/TableCount";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import useFormValidation, { IFormErrors } from "hooks/useFormValidation";
import { getErrorReason } from "interfaces/errors";
import { isQueryablePlatform } from "interfaces/platform";
import { IPolicyStats } from "interfaces/policy";
import PATHS from "router/paths";
import globalPoliciesAPI from "services/entities/global_policies";
import hostsAPI from "services/entities/hosts";
import { monthDayYearFormat } from "utilities/date_format";

import customGroupsAPI, {
  ICustomGroup,
  ICustomGroupDetail,
  ICustomGroupEnrollSecret,
} from "./customGroupsAPI";
import {
  groupHostsPath,
  groupPath,
  GROUPS_PATH,
  useGroupAssignments,
  useGroups,
} from "./GroupCells";

const baseClass = "custom-groups";
const NAME_MAX_LENGTH = 100; // custom_groups.name
const DESCRIPTION_MAX_LENGTH = 255; // custom_groups.description

const PLATFORM_NAMES: Record<string, string> = {
  darwin: "macOS",
  windows: "Windows",
  linux: "Linux",
  chrome: "ChromeOS",
  ios: "iOS",
  ipados: "iPadOS",
  android: "Android",
};
export const platformText = (platforms?: string) =>
  platforms
    ? platforms
        .split(",")
        .map((p) => PLATFORM_NAMES[p.trim()] ?? p.trim())
        .join(", ")
    : "All platforms";

const errorText = (err: unknown, fallback: string) =>
  getErrorReason(err) || fallback;

const useRefreshGroups = () => {
  const queryClient = useQueryClient();
  return () => {
    queryClient.invalidateQueries(["custom-groups"]);
    queryClient.invalidateQueries(["custom-group-assignments"]);
    queryClient.invalidateQueries(["custom-group"]);
    queryClient.invalidateQueries(["custom-group-enroll-secrets"]);
  };
};

// //////////////////////////////////////////////////////////////////////////////
// Add / edit a group
// //////////////////////////////////////////////////////////////////////////////

interface IGroupFormData {
  name: string;
  description: string;
}

const validateGroup = ({ name }: IGroupFormData): IFormErrors => {
  const errors: IFormErrors = {};
  if (!name.trim()) errors.name = "Enter a group name";
  return errors;
};

interface IGroupFormModalProps {
  group?: ICustomGroup;
  onExit: () => void;
  onSaved: (group: ICustomGroupDetail) => void;
}

const GroupFormModal = ({ group, onExit, onSaved }: IGroupFormModalProps) => {
  const {
    formData,
    setField,
    getError,
    clearFieldError,
    validateField,
    handleSubmit,
    isSubmitting,
  } = useFormValidation<IGroupFormData>({
    initialFormData: {
      name: group?.name ?? "",
      description: group?.description ?? "",
    },
    validate: validateGroup,
  });

  const onSave = async ({ name, description }: IGroupFormData) => {
    try {
      const resp = group
        ? await customGroupsAPI.modify(
            group.id,
            name.trim(),
            description.trim()
          )
        : await customGroupsAPI.create(name.trim(), description.trim());
      notify.success(group ? "Group updated." : "Group added.");
      onSaved(resp.group);
    } catch (err) {
      notify.error(
        errorText(err, "Couldn't save the group. Please try again."),
        {
          response: err,
        }
      );
    }
  };

  return (
    <Modal title={group ? "Edit group" : "Add group"} onExit={onExit}>
      <form onSubmit={handleSubmit(onSave)}>
        <InputField
          name="name"
          label="Name"
          placeholder="Depot devices"
          value={formData.name}
          autofocus
          error={getError("name")}
          onChange={(value: string) => setField("name", value)}
          onFocus={() => clearFieldError("name")}
          onBlur={() => validateField("name")}
          disabled={isSubmitting}
          inputOptions={{ maxLength: NAME_MAX_LENGTH }}
        />
        <InputField
          name="description"
          label="Description"
          value={formData.description}
          onChange={(value: string) => setField("description", value)}
          disabled={isSubmitting}
          inputOptions={{ maxLength: DESCRIPTION_MAX_LENGTH }}
          helpText="Optional. What kind of devices belong here."
        />
        <div className="modal-cta-wrap">
          <Button
            type="submit"
            isLoading={isSubmitting}
            disabled={isSubmitting}
          >
            Save
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSubmitting}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  );
};

// //////////////////////////////////////////////////////////////////////////////
// Add devices to a group
// //////////////////////////////////////////////////////////////////////////////

interface IAddHostsModalProps {
  group: ICustomGroupDetail;
  groups: ICustomGroup[];
  onExit: () => void;
  onSaved: () => void;
}

const AddHostsModal = ({
  group,
  groups,
  onExit,
  onSaved,
}: IAddHostsModalProps) => {
  const [search, setSearch] = useState("");
  const [debounced, setDebounced] = useState("");
  const [picked, setPicked] = useState<Record<number, string>>({});
  const { data: assignments } = useGroupAssignments();

  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search.trim()), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const { data: hosts, isFetching } = useQuery(
    ["custom-group-host-search", debounced],
    () => hostsAPI.loadHosts({ globalFilter: debounced, perPage: 50 }),
    { select: (data) => data.hosts, keepPreviousData: true }
  );

  const { mutate: add, isLoading: isSaving } = useMutation(
    () =>
      customGroupsAPI.addHosts(
        group.id,
        Object.keys(picked).map((id) => Number(id))
      ),
    {
      onSuccess: () => {
        notify.success("Devices added to the group.");
        onSaved();
      },
      onError: (err) => {
        notify.error(errorText(err, "Couldn't add the devices."), {
          response: err,
        });
      },
    }
  );

  const pickedCount = Object.keys(picked).length;
  const toggle = (id: number, name: string) =>
    setPicked((prev) => {
      const next = { ...prev };
      if (next[id]) delete next[id];
      else next[id] = name;
      return next;
    });

  return (
    <Modal title={`Add devices to ${group.name}`} onExit={onExit} width="large">
      <div className={`${baseClass}__add-hosts`}>
        <InputField
          name="search"
          label="Search devices"
          placeholder="Name, serial number, email..."
          value={search}
          autofocus
          onChange={(value: string) => setSearch(value)}
        />
        <div className={`${baseClass}__pick-list`}>
          {isFetching && !hosts && <Spinner />}
          {hosts && hosts.length === 0 && (
            <p className={`${baseClass}__empty`}>No devices match.</p>
          )}
          {(hosts ?? []).map((h) => {
            const currentId = assignments?.host_groups?.[String(h.id)];
            const current = groups.find((g) => g.id === currentId);
            const inThisGroup = currentId === group.id;
            return (
              <div className={`${baseClass}__pick-row`} key={h.id}>
                <Checkbox
                  name={`host-${h.id}`}
                  ariaLabel={h.display_name}
                  value={inThisGroup || !!picked[h.id]}
                  disabled={inThisGroup}
                  onChange={() => toggle(h.id, h.display_name)}
                >
                  {h.display_name}
                </Checkbox>
                <span className={`${baseClass}__pick-note`}>
                  {h.hardware_serial}
                  {inThisGroup && " · already in this group"}
                  {!inThisGroup && current && ` · now in ${current.name}`}
                </span>
              </div>
            );
          })}
        </div>
        <p className={`${baseClass}__help`}>
          A device is in one group at a time. Adding a device that is in another
          group moves it here.
        </p>
        <div className="modal-cta-wrap">
          <Button
            onClick={() => add()}
            isLoading={isSaving}
            disabled={isSaving || pickedCount === 0}
          >
            {pickedCount > 0 ? `Add ${pickedCount}` : "Add"}
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSaving}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
  );
};

// --- The enroll secret that puts new devices in a group ---

/** Enough of a secret to tell it apart from the others without showing it. */
export const secretHint = (secret: string) =>
  secret.length > 8 ? `${secret.slice(0, 6)}…` : "••••••";

interface IEnrollSecretModalProps {
  group: ICustomGroupDetail;
  groups: ICustomGroup[];
  onExit: () => void;
  onSaved: () => void;
}

const EnrollSecretModal = ({
  group,
  groups,
  onExit,
  onSaved,
}: IEnrollSecretModalProps) => {
  const { data: secrets, isLoading, isError } = useQuery<
    { enroll_secrets: ICustomGroupEnrollSecret[] },
    Error,
    ICustomGroupEnrollSecret[]
  >(["custom-group-enroll-secrets"], () => customGroupsAPI.enrollSecrets(), {
    select: (data) => data.enroll_secrets ?? [],
    staleTime: 0,
  });
  // undefined until the user picks something: then the saved link shows.
  const [picked, setPicked] = useState<string | undefined>(undefined);

  const savedId = secrets?.find((s) => s.group_id === group.id)?.id ?? "";
  const value = picked ?? savedId;
  const selected = secrets?.find((s) => s.id === value);

  const { mutate: save, isLoading: isSaving } = useMutation(
    () => customGroupsAPI.setEnrollSecret(group.id, value || null),
    {
      onSuccess: () => {
        notify.success(
          value
            ? `New devices that enroll with this secret join ${group.name}.`
            : `${group.name} has no enroll secret any more.`
        );
        onSaved();
      },
      onError: (err) => {
        notify.error(errorText(err, "Couldn't save the enroll secret."), {
          response: err,
        });
      },
    }
  );

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    if (isError || !secrets) {
      return (
        <DataError description="The enroll secrets could not be loaded." />
      );
    }
    return (
      <>
        <DropdownWrapper
          name="custom-group-enroll-secret"
          label="Enroll secret"
          ariaLabel="Enroll secret"
          value={value}
          options={[
            { label: "No enroll secret", value: "" },
            ...secrets.map((s) => {
              const other =
                s.group_id !== null && s.group_id !== group.id
                  ? groups.find((g) => g.id === s.group_id)
                  : undefined;
              return {
                label: secretHint(s.secret),
                value: s.id,
                helpText: other
                  ? `Already used by ${other.name}`
                  : `Added ${monthDayYearFormat(s.created_at)}`,
                isDisabled: !!other,
              };
            }),
          ]}
          onChange={(option) => setPicked(option?.value ?? "")}
          isDisabled={isSaving}
          helpText="Secrets are added and deleted under Hosts → Manage enroll secret."
        />
        {selected && (
          <InputFieldHiddenContent
            name="custom-group-enroll-secret-value"
            label="Secret"
            value={selected.secret}
            helpText={`Build the installer for ${group.name} with this secret.`}
          />
        )}
      </>
    );
  };

  return (
    <Modal title="Enroll secret" onExit={onExit}>
      <div className={`${baseClass}__enroll-secret`}>
        <p>
          A device that enrolls with this secret is put in{" "}
          <strong>{group.name}</strong> automatically. A device that already has
          a group keeps it.
        </p>
        {renderBody()}
        <div className="modal-cta-wrap">
          <Button
            onClick={() => save()}
            isLoading={isSaving}
            disabled={isSaving || !secrets || value === savedId}
          >
            Save
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSaving}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
  );
};

// --- Tables ---
// Fleet's own TableContainer, so they look and behave like every other table in Fleet
// (border, rounded corners, sorting, paging, empty state).

interface ISortHeaderProps {
  column: { isSortedDesc: boolean };
}
const sortHeader = (title: string) => (props: ISortHeaderProps) => (
  <HeaderCell value={title} isSortedDesc={props.column.isSortedDesc} />
);

interface ICell<T, V = string> {
  cell: { value: V };
  row: { original: T };
}

const platformCell = (platforms?: string) => {
  const list = (platforms ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter(isQueryablePlatform);
  return list.length ? (
    <PlatformCell platforms={list} />
  ) : (
    <TextCell value="All platforms" />
  );
};

const groupColumns = [
  {
    title: "Group",
    Header: sortHeader("Group"),
    accessor: "name",
    sortType: "caseInsensitive",
    Cell: (props: ICell<ICustomGroup>) => (
      <LinkCell
        value={props.cell.value}
        path={groupPath(props.row.original.id)}
      />
    ),
  },
  {
    title: "Description",
    Header: "Description",
    accessor: "description",
    disableSortBy: true,
    Cell: (props: ICell<ICustomGroup>) => <TextCell value={props.cell.value} />,
  },
  {
    title: "Devices",
    Header: sortHeader("Devices"),
    accessor: "host_count",
    Cell: (props: ICell<ICustomGroup, number>) =>
      props.cell.value > 0 ? (
        <LinkCell
          value={String(props.cell.value)}
          path={groupHostsPath(props.row.original.name)}
          title="Show these devices in the hosts list"
        />
      ) : (
        <TextCell value={0} />
      ),
  },
  {
    title: "Policies",
    Header: sortHeader("Policies"),
    accessor: "policy_count",
    Cell: (props: ICell<ICustomGroup, number>) => (
      <TextCell value={props.cell.value} />
    ),
  },
  {
    title: "Enroll secret",
    Header: "Enroll secret",
    accessor: "has_enroll_secret",
    disableSortBy: true,
    Cell: (props: ICell<ICustomGroup, boolean | undefined>) => (
      <TextCell value={props.cell.value ? "Linked" : undefined} />
    ),
  },
];

interface IPolicyRow {
  id: number;
  name: string;
  platform: string;
  here: boolean;
  appliesTo: string;
}

type IHostRow = ICustomGroupDetail["hosts"][number];

// --- One group ---

interface IGroupDetailProps {
  groupId: number;
  canEdit: boolean;
  router: InjectedRouter;
}

const GroupDetail = ({ groupId, canEdit, router }: IGroupDetailProps) => {
  const refresh = useRefreshGroups();
  const { data: groups } = useGroups();
  const { data: assignments } = useGroupAssignments();
  const { data: group, isLoading, isError } = useQuery<
    { group: ICustomGroupDetail },
    Error,
    ICustomGroupDetail
  >(["custom-group", groupId], () => customGroupsAPI.get(groupId), {
    select: (data) => data.group,
  });
  const { data: policies, isLoading: isLoadingPolicies } = useQuery<
    { policies?: IPolicyStats[] },
    Error,
    IPolicyStats[]
  >(["custom-group-policies"], () => globalPoliciesAPI.loadAll(), {
    select: (data) => data.policies ?? [],
  });

  const [ticked, setTicked] = useState<number[] | null>(null);
  const [modal, setModal] = useState<
    null | "edit" | "delete" | "hosts" | "secret" | "confirm-policies"
  >(null);
  const [isBusy, setIsBusy] = useState(false);

  const saved = useMemo(() => group?.policy_ids ?? [], [group]);
  const current = ticked ?? saved;
  const isDirty =
    ticked !== null &&
    (ticked.length !== saved.length ||
      ticked.some((id) => !saved.includes(id)));

  // Policies leaving this group that are in no other group: they will apply to every device.
  const becomingGlobal = useMemo(() => {
    if (!policies || !assignments) return [];
    return policies.filter((p) => {
      if (!saved.includes(p.id) || current.includes(p.id)) return false;
      const others = (assignments.policy_groups?.[String(p.id)] ?? []).filter(
        (id) => id !== groupId
      );
      return others.length === 0;
    });
  }, [policies, assignments, saved, current, groupId]);

  const groupName = group?.name ?? "";
  const policyRows: IPolicyRow[] = useMemo(
    () =>
      (policies ?? []).map((p) => {
        const others = (assignments?.policy_groups?.[String(p.id)] ?? [])
          .filter((id) => id !== groupId)
          .map((id) => groups?.find((g) => g.id === id)?.name)
          .filter(Boolean);
        const here = current.includes(p.id);
        let appliesTo = "All devices";
        if (here) appliesTo = [groupName, ...others].join(", ");
        else if (others.length) appliesTo = others.join(", ");
        return {
          id: p.id,
          name: p.name,
          platform: p.platform,
          here,
          appliesTo,
        };
      }),
    [policies, assignments, groups, current, groupId, groupName]
  );

  if (isLoading || isLoadingPolicies) return <Spinner />;
  if (isError || !group) {
    return <DataError description="This group could not be loaded." />;
  }

  const run = async (
    work: () => Promise<unknown>,
    ok: string,
    fail: string
  ) => {
    setIsBusy(true);
    try {
      await work();
      notify.success(ok);
      refresh();
      return true;
    } catch (err) {
      notify.error(errorText(err, fail), { response: err });
      return false;
    } finally {
      setIsBusy(false);
    }
  };

  const savePolicies = async () => {
    const ok = await run(
      () => customGroupsAPI.setPolicies(group.id, current),
      "Policies saved. Devices follow at their next check-in.",
      "Couldn't save the policies."
    );
    if (ok) {
      setTicked(null);
      setModal(null);
    }
  };

  const removeHost = (hostId: number, name: string) =>
    run(
      () => customGroupsAPI.setHostGroup(hostId, null),
      `${name} removed from the group.`,
      "Couldn't remove the device."
    );

  const deleteGroup = async () => {
    setIsBusy(true);
    try {
      await customGroupsAPI.destroy(group.id);
      notify.success("Group deleted.");
      refresh();
      router.push(GROUPS_PATH);
    } catch (err) {
      notify.error(errorText(err, "Couldn't delete the group."), {
        response: err,
      });
      setIsBusy(false);
      setModal(null);
    }
  };

  const toggle = (id: number) =>
    setTicked(
      current.includes(id) ? current.filter((p) => p !== id) : [...current, id]
    );

  const policyColumns = [
    {
      title: "Policy",
      Header: sortHeader("Policy"),
      accessor: "name",
      sortType: "caseInsensitive",
      Cell: (props: ICell<IPolicyRow>) => (
        <Checkbox
          name={`policy-${props.row.original.id}`}
          ariaLabel={props.row.original.name}
          value={props.row.original.here}
          disabled={!canEdit || isBusy}
          onChange={() => toggle(props.row.original.id)}
        >
          {props.row.original.name}
          <BuiltinPolicyTag policyId={props.row.original.id} />
        </Checkbox>
      ),
    },
    {
      title: "Platforms",
      Header: "Platforms",
      accessor: "platform",
      disableSortBy: true,
      Cell: (props: ICell<IPolicyRow>) => platformCell(props.cell.value),
    },
    {
      title: "Applies to",
      Header: "Applies to",
      accessor: "appliesTo",
      disableSortBy: true,
      Cell: (props: ICell<IPolicyRow>) => <TextCell value={props.cell.value} />,
    },
  ];

  const hostColumns = [
    {
      title: "Device",
      Header: sortHeader("Device"),
      accessor: "display_name",
      sortType: "caseInsensitive",
      Cell: (props: ICell<IHostRow>) => (
        <LinkCell
          value={props.cell.value}
          path={PATHS.HOST_DETAILS(props.row.original.id)}
        />
      ),
    },
    {
      title: "Serial number",
      Header: "Serial number",
      accessor: "hardware_serial",
      disableSortBy: true,
      Cell: (props: ICell<IHostRow>) => <TextCell value={props.cell.value} />,
    },
    {
      title: "Platform",
      Header: "Platform",
      accessor: "platform",
      disableSortBy: true,
      Cell: (props: ICell<IHostRow>) => platformCell(props.cell.value),
    },
    ...(canEdit
      ? [
          {
            title: "",
            Header: "",
            id: "actions",
            accessor: "id",
            disableSortBy: true,
            Cell: (props: ICell<IHostRow>) => (
              <div className={`${baseClass}__row-action`}>
                <Button
                  variant="secondary"
                  size="small"
                  ariaLabel={`Remove ${props.row.original.display_name} from the group`}
                  onClick={() =>
                    removeHost(
                      props.row.original.id,
                      props.row.original.display_name
                    )
                  }
                  disabled={isBusy}
                >
                  Remove
                </Button>
              </div>
            ),
          },
        ]
      : []),
  ];

  return (
    <>
      <div className={`${baseClass}__header-wrap`}>
        <Link to={GROUPS_PATH} className={`${baseClass}__back`}>
          ← All groups
        </Link>
        <div className={`${baseClass}__header`}>
          <h1>{group.name}</h1>
          {canEdit && (
            <div className={`${baseClass}__actions`}>
              <Button variant="secondary" onClick={() => setModal("edit")}>
                Edit
              </Button>
              <Button variant="secondary" onClick={() => setModal("delete")}>
                Delete
              </Button>
            </div>
          )}
        </div>
        {group.description && <PageDescription content={group.description} />}
      </div>

      <section className={`${baseClass}__section`}>
        <div className={`${baseClass}__section-text`}>
          <h2>Policies</h2>
          <p className={`${baseClass}__help`}>
            Ticked policies apply to the devices in this group. A policy that is
            ticked in no group applies to every device. A policy only runs on
            the platforms it targets, so one group can hold Macs and PCs.
          </p>
        </div>
        <TableContainer
          className={`${baseClass}__policies-table`}
          isLoading={false}
          columnConfigs={policyColumns}
          data={policyRows}
          defaultSortHeader="name"
          defaultSortDirection="asc"
          resultsTitle="policies"
          showMarkAllPages={false}
          isAllPagesSelected={false}
          disablePagination
          disableMultiRowSelect
          renderCount={() =>
            policyRows.length ? (
              <TableCount name="policies" count={policyRows.length} />
            ) : null
          }
          customControl={() =>
            canEdit ? (
              <Button
                onClick={() =>
                  becomingGlobal.length
                    ? setModal("confirm-policies")
                    : savePolicies()
                }
                disabled={!isDirty || isBusy}
                isLoading={isBusy && isDirty}
              >
                Save policies
              </Button>
            ) : null
          }
          emptyComponent={() => (
            <EmptyState
              header="No policies"
              info="Policies you add on the Policies page will appear here."
            />
          )}
        />
      </section>

      <section className={`${baseClass}__section`}>
        <div className={`${baseClass}__section-text`}>
          <h2>Devices</h2>
          <p className={`${baseClass}__help`}>
            {group.has_enroll_secret
              ? "New devices that enroll with this group's enroll secret are added automatically."
              : "Add devices by hand, or link an enroll secret so that new devices are added automatically."}
          </p>
        </div>
        <TableContainer
          className={`${baseClass}__devices-table`}
          isLoading={false}
          columnConfigs={hostColumns}
          data={group.hosts}
          defaultSortHeader="display_name"
          defaultSortDirection="asc"
          resultsTitle="devices"
          showMarkAllPages={false}
          isAllPagesSelected={false}
          isClientSidePagination
          disableMultiRowSelect
          renderCount={() => (
            <TableCount name="devices" count={group.hosts.length} />
          )}
          customControl={() => (
            <div className={`${baseClass}__actions`}>
              {group.hosts.length > 0 && (
                <Link to={groupHostsPath(group.name)}>
                  Open in the hosts list
                </Link>
              )}
              {canEdit && (
                <Button variant="secondary" onClick={() => setModal("secret")}>
                  Enroll secret
                </Button>
              )}
              {canEdit && (
                <Button variant="secondary" onClick={() => setModal("hosts")}>
                  Add devices
                </Button>
              )}
            </div>
          )}
          emptyComponent={() => (
            <EmptyState
              header="No devices in this group"
              info="Add devices here, or use Actions → Change group on a device's page."
            />
          )}
        />
      </section>

      {modal === "edit" && (
        <GroupFormModal
          group={group}
          onExit={() => setModal(null)}
          onSaved={() => {
            refresh();
            setModal(null);
          }}
        />
      )}
      {modal === "hosts" && (
        <AddHostsModal
          group={group}
          groups={groups ?? []}
          onExit={() => setModal(null)}
          onSaved={() => {
            refresh();
            setModal(null);
          }}
        />
      )}
      {modal === "secret" && (
        <EnrollSecretModal
          group={group}
          groups={groups ?? []}
          onExit={() => setModal(null)}
          onSaved={() => {
            refresh();
            setModal(null);
          }}
        />
      )}
      {modal === "confirm-policies" && (
        <Modal title="Apply to all devices?" onExit={() => setModal(null)}>
          <>
            <p>
              These policies would be in no group any more, so they would apply
              to <strong>every device</strong>:
            </p>
            <ul>
              {becomingGlobal.map((p) => (
                <li key={p.id}>{p.name}</li>
              ))}
            </ul>
            <div className="modal-cta-wrap">
              <Button
                onClick={savePolicies}
                isLoading={isBusy}
                disabled={isBusy}
              >
                Save anyway
              </Button>
              <Button variant="secondary" onClick={() => setModal(null)}>
                Cancel
              </Button>
            </div>
          </>
        </Modal>
      )}
      {modal === "delete" && (
        <Modal title="Delete group" onExit={() => setModal(null)}>
          <>
            {saved.length > 0 ? (
              <p>
                {group.name} still has {saved.length}{" "}
                {saved.length === 1 ? "policy" : "policies"}. Untick them and
                save first, so it is clear what happens to each one.
              </p>
            ) : (
              <p>
                Delete <strong>{group.name}</strong>? Its {group.hosts.length}{" "}
                {group.hosts.length === 1 ? "device" : "devices"} will have no
                group. The devices themselves are not removed from Fleet.
              </p>
            )}
            <div className="modal-cta-wrap">
              {saved.length === 0 && (
                <Button
                  variant="alert"
                  onClick={deleteGroup}
                  isLoading={isBusy}
                  disabled={isBusy}
                >
                  Delete
                </Button>
              )}
              <Button variant="secondary" onClick={() => setModal(null)}>
                {saved.length === 0 ? "Cancel" : "Close"}
              </Button>
            </div>
          </>
        </Modal>
      )}
    </>
  );
};

// --- All groups ---

interface IGroupsPageProps {
  router: InjectedRouter;
  params: { group_id?: string };
}

const GroupsPage = ({ router, params }: IGroupsPageProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const canEdit = !!(isGlobalAdmin || isGlobalMaintainer);
  const refresh = useRefreshGroups();
  const { data: groups, isLoading, isError } = useGroups();
  const [isAdding, setIsAdding] = useState(false);
  const groupId = params?.group_id ? Number(params.group_id) : undefined;

  if (groupId) {
    return (
      <MainContent className={baseClass}>
        <GroupDetail groupId={groupId} canEdit={canEdit} router={router} />
      </MainContent>
    );
  }

  const renderList = () => {
    if (isLoading) return <Spinner />;
    if (isError || !groups) {
      return <DataError description="The groups could not be loaded." />;
    }
    return (
      <TableContainer
        className={`${baseClass}__groups-table`}
        isLoading={false}
        columnConfigs={groupColumns}
        data={groups}
        defaultSortHeader="name"
        defaultSortDirection="asc"
        resultsTitle="groups"
        showMarkAllPages={false}
        isAllPagesSelected={false}
        isClientSidePagination
        disableMultiRowSelect
        renderCount={() =>
          groups.length ? (
            <TableCount name="groups" count={groups.length} />
          ) : null
        }
        emptyComponent={() => (
          <EmptyState
            header="No groups"
            info="Add a group, put devices in it and choose its policies."
          />
        )}
      />
    );
  };

  return (
    <MainContent className={baseClass}>
      <div className={`${baseClass}__header-wrap`}>
        <div className={`${baseClass}__header`}>
          <h1>Groups</h1>
          {canEdit && (
            <Button onClick={() => setIsAdding(true)}>Add group</Button>
          )}
        </div>
        <PageDescription content="Put each device in a group, and choose which policies apply to each group." />
      </div>
      {renderList()}
      {isAdding && (
        <GroupFormModal
          onExit={() => setIsAdding(false)}
          onSaved={(group) => {
            refresh();
            setIsAdding(false);
            router.push(groupPath(group.id));
          }}
        />
      )}
    </MainContent>
  );
};

export default GroupsPage;
