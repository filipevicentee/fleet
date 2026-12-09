/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: notifications. The Notifications page. First tab: what IT should know about
// (a device fails a policy, a fix did not help, a script failed, a check is not answering,
// plus a record of shown recovery keys and new devices). Second tab: every script our
// Fleet ran on a device by itself or from one of our buttons, and the one switch that
// turns automatic runs off.

import InstallOnDeviceModal from "custom/AppCatalog/InstallOnDeviceModal";
import customAutomationAPI, {
  ICustomAutomationOverview,
} from "custom/PolicyAutomation/customAutomationAPI";
import React, { useContext, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { InjectedRouter } from "react-router";
import { Tab, TabList, Tabs } from "react-tabs";

import Button from "components/buttons/Button";
import DataError from "components/DataError";
import EmptyState from "components/EmptyState";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import Slider from "components/forms/fields/Slider";
import { HumanTimeDiffWithDateTip } from "components/HumanTimeDiffWithDateTip";
import MainContent from "components/MainContent";
import PageDescription from "components/PageDescription";
import Spinner from "components/Spinner";
import TableContainer from "components/TableContainer";
import TextCell from "components/TableContainer/DataTable/TextCell";
import TableCount from "components/TableContainer/TableCount";
import TabNav from "components/TabNav";
import TabText from "components/TabText";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";

import customNotificationsAPI, {
  CustomNotificationFilter,
  CustomNotificationType,
  ICustomNotification,
  ICustomNotificationsResponse,
  ICustomScriptRun,
} from "./customNotificationsAPI";
import { OPEN_COUNT_QUERY_KEY } from "./NavBadge";
import { AUTOMATION_QUERY_KEY, NOTIFICATIONS_PATH, RUNS_PATH } from "./paths";
import { Device, ICell, runColumns } from "./runs";

export { runResult, runStartedBy } from "./runs";

const baseClass = "custom-notifications";

export const TYPE_LABELS: Record<CustomNotificationType, string> = {
  policy_failed: "Policy failed",
  fix_did_not_help: "Fix did not help",
  script_failed: "Script failed",
  check_not_answering: "Check not answering",
  recovery_key_shown: "Recovery key shown",
  new_device: "New device added",
  password_changed: "Password changed",
  password_shown: "Password shown",
  erase_requested: "Erase requested",
  erase_started: "Erase started",
  erase_failed: "Erase did not happen",
  erase_not_stopped: "Erase could not be stopped",
  erase_unconfirmed: "Erase not confirmed",
  erase_unclear: "Erase answer unclear",
  erase_dismissed: "Erase dismissed",
  lock_requested: "Lock requested",
  lock_done: "Device locked",
  lock_lifted: "Device unlocked",
  lock_failed: "Lock did not happen",
  lock_unclear: "Lock answer unclear",
  lock_not_restarted: "Locked, not restarted",
  lock_key_kept: "Key not replaced",
  app_requested: "App requested",
  app_install_failed: "App install failed",
};

const FILTERS: { value: CustomNotificationFilter; label: string }[] = [
  { value: "attention", label: "Needs attention" },
  { value: "info", label: "Information" },
  { value: "closed", label: "Closed" },
  { value: "all", label: "All" },
];

// "All types", then every kind there is, in the order of TYPE_LABELS.
const TYPE_FILTERS: { value: CustomNotificationType | ""; label: string }[] = [
  { value: "", label: "All types" },
  ...(Object.keys(TYPE_LABELS) as CustomNotificationType[]).map((value) => ({
    value,
    label: TYPE_LABELS[value],
  })),
];

const EMPTY: Record<
  CustomNotificationFilter,
  { header: string; info: string }
> = {
  attention: {
    header: "Nothing needs attention",
    info:
      "A device that fails a policy set to notify, a fix that did not help, a script that failed, a check that is not answering, an erase that did not happen, an app someone asked for or an app that could not be installed shows up here.",
  },
  info: {
    header: "Nothing yet",
    info:
      "New devices, shown recovery keys, changed and shown passwords, and erases are recorded here.",
  },
  closed: {
    header: "Nothing closed yet",
    info: "Notifications that were resolved or marked as done are kept here.",
  },
  all: { header: "No notifications", info: "Nothing has happened yet." },
};

/** The sentence that says what happened. */
export const NotificationText = ({ n }: { n: ICustomNotification }) => {
  const device = (
    <Device id={n.host_id} name={n.host_name} exists={n.host_exists} />
  );
  const policy = <b>{n.policy_name || "a policy"}</b>;
  switch (n.type) {
    case "policy_failed":
      return (
        <>
          {device} fails {policy}
        </>
      );
    case "fix_did_not_help":
      return (
        <>
          {device} still fails {policy} after{" "}
          {n.script_name ? <b>{n.script_name}</b> : "the script"} ran
        </>
      );
    case "script_failed":
      return (
        <>
          {n.script_name ? <b>{n.script_name}</b> : "A script"} failed on{" "}
          {device}
        </>
      );
    case "check_not_answering":
      return (
        <>
          {device} has given no answer for {policy} for a day
        </>
      );
    case "recovery_key_shown":
      return (
        <>
          {n.actor || "Someone"} showed the recovery key of {device}
        </>
      );
    case "new_device":
      return <>{device} was added</>;
    case "password_changed":
      return (
        <>
          {n.actor || "Someone"} changed the password of an account on {device}
        </>
      );
    case "erase_requested":
      return (
        <>
          {n.actor || "Someone"} asked for {device} to be erased
        </>
      );
    case "erase_started":
      return <>{device} accepted the erase and is erasing itself</>;
    case "erase_failed":
      return <>{device} was not erased</>;
    case "erase_not_stopped":
      return <>{device} is erasing itself although the erase was canceled</>;
    case "erase_unconfirmed":
      return <>{device} picked up an erase and was set up again</>;
    case "erase_unclear":
      return <>{device} did not say whether it started erasing itself</>;
    case "erase_dismissed":
      return (
        <>
          {n.actor || "Someone"} dismissed &quot;Erase did not go through&quot;
          for {device}
        </>
      );
    case "lock_requested":
      return (
        <>
          {n.actor || "Someone"} asked for {device} to be locked
        </>
      );
    case "lock_done":
      return <>{device} locked itself and asks for its recovery key</>;
    case "lock_lifted":
      return <>{device} starts by itself again</>;
    case "lock_failed":
      return <>{device} was not locked</>;
    case "lock_unclear":
      return <>{device} did not say whether it locked itself</>;
    case "lock_not_restarted":
      return <>{device} was locked but has not restarted</>;
    case "lock_key_kept":
      return <>{device} was unlocked, and its recovery key was not replaced</>;
    case "app_requested":
      // The app's name is the person's own text: plain text, never markup or a link.
      return (
        <>
          {n.actor || "Someone"} at {device} asks for the app{" "}
          <b>{n.subject || "(no name)"}</b>
        </>
      );
    case "app_install_failed":
      return (
        <>
          <b>{n.subject || "An app"}</b> could not be installed on {device}
          {n.actor ? `, asked for by ${n.actor}` : ""}
        </>
      );
    case "password_shown":
      return (
        <>
          {n.actor || "Someone"} showed the new password of an account on{" "}
          {device}
        </>
      );
    default:
      return <>{device}</>;
  }
};

// --- Notifications tab ---

const NotificationsTab = ({ canEdit }: { canEdit: boolean }) => {
  const queryClient = useQueryClient();
  const [show, setShow] = useState<CustomNotificationFilter>("attention");
  const [type, setType] = useState<CustomNotificationType | "">("");
  const [installFor, setInstallFor] = useState<ICustomNotification | null>(
    null
  );

  const { data, isLoading, isError } = useQuery<
    ICustomNotificationsResponse,
    Error
  >(
    ["custom-notifications", show, type],
    () => customNotificationsAPI.list(show, type),
    { keepPreviousData: true, refetchInterval: 60 * 1000 }
  );

  const { mutate: markDone, isLoading: isMarking } = useMutation(
    (id: number) => customNotificationsAPI.done(id),
    {
      onSuccess: () => {
        queryClient.invalidateQueries(["custom-notifications"]);
        queryClient.invalidateQueries(OPEN_COUNT_QUERY_KEY);
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) || "Couldn't mark it as done. Please try again.",
          { response: err }
        );
      },
    }
  );

  // Built once per change of what they depend on, so that a refresh of the list does not
  // rebuild every cell (and take the keyboard focus off a Done button).
  const columns = useMemo(
    () => [
      {
        title: "When",
        Header: "When",
        accessor: "created_at",
        disableSortBy: true,
        Cell: (props: ICell<ICustomNotification>) => (
          <HumanTimeDiffWithDateTip timeString={props.cell.value} />
        ),
      },
      {
        title: "Type",
        Header: "Type",
        accessor: "type",
        disableSortBy: true,
        Cell: (props: ICell<ICustomNotification, CustomNotificationType>) => (
          <TextCell value={TYPE_LABELS[props.cell.value] ?? props.cell.value} />
        ),
      },
      {
        title: "What happened",
        Header: "What happened",
        accessor: "id",
        id: "what",
        disableSortBy: true,
        Cell: (props: ICell<ICustomNotification, number>) => (
          <div className={`${baseClass}__what`}>
            <span>
              <NotificationText n={props.row.original} />
            </span>
            {props.row.original.detail && (
              <span
                className={`${baseClass}__detail`}
                title={props.row.original.detail}
              >
                {props.row.original.detail}
              </span>
            )}
            {/* What a person typed at a device: shown as text to read and copy, never as
            a link to click. */}
            {props.row.original.link && (
              <span
                className={`${baseClass}__detail`}
                title={props.row.original.link}
              >
                {props.row.original.link}
              </span>
            )}
          </div>
        ),
      },
      {
        title: "Status",
        Header: "Status",
        accessor: "open",
        disableSortBy: true,
        Cell: (props: ICell<ICustomNotification, boolean>) => {
          const n = props.row.original;
          if (!n.needs_attention) return <TextCell value="For information" />;
          if (n.open) {
            return canEdit ? (
              <div className={`${baseClass}__buttons`}>
                {n.type === "app_requested" && n.host_exists && (
                  <Button
                    variant="secondary"
                    size="small"
                    ariaLabel={`Install on this device: ${n.host_name}`}
                    onClick={() => setInstallFor(n)}
                  >
                    Install on this device
                  </Button>
                )}
                <Button
                  variant="secondary"
                  size="small"
                  ariaLabel={`Mark as done: ${TYPE_LABELS[n.type]}, ${
                    n.host_name
                  }`}
                  onClick={() => markDone(n.id)}
                  disabled={isMarking}
                >
                  Done
                </Button>
              </div>
            ) : (
              <TextCell value="Open" />
            );
          }
          return (
            <span className={`${baseClass}__closed`}>
              {n.closed_by === "resolved"
                ? "Resolved"
                : `Done by ${n.closed_by || "someone"}`}
              {n.closed_at && (
                <>
                  {" · "}
                  <HumanTimeDiffWithDateTip timeString={n.closed_at} />
                </>
              )}
            </span>
          );
        },
      },
    ],
    [canEdit, isMarking, markDone]
  );

  if (isLoading && !data) return <Spinner />;
  const rows = isError ? [] : data?.notifications ?? [];

  return (
    <>
      {installFor && (
        <InstallOnDeviceModal
          hostId={installFor.host_id}
          hostName={installFor.host_name}
          hostPlatform={installFor.host_platform}
          requested={installFor.subject}
          onExit={() => setInstallFor(null)}
          onQueued={() => setInstallFor(null)}
        />
      )}
      <TableContainer
        className={`${baseClass}__table`}
        isLoading={false}
        columnConfigs={columns}
        data={rows}
        // Newest first, as the server sends them (Fleet's table would otherwise re-order).
        defaultSortHeader="created_at"
        defaultSortDirection="desc"
        resultsTitle="notifications"
        showMarkAllPages={false}
        isAllPagesSelected={false}
        isClientSidePagination
        disableMultiRowSelect
        disableHighlightOnHover
        renderCount={() =>
          rows.length ? (
            <TableCount name="notifications" count={rows.length} />
          ) : null
        }
        customControl={() => (
          <div className={`${baseClass}__filters`}>
            <DropdownWrapper
              name="custom-notifications-show"
              ariaLabel="Show"
              className={`${baseClass}__filter`}
              variant="table-filter"
              value={show}
              options={FILTERS}
              onChange={(option) =>
                setShow(
                  (option?.value as CustomNotificationFilter) ?? "attention"
                )
              }
            />
            <DropdownWrapper
              name="custom-notifications-type"
              ariaLabel="Type"
              className={`${baseClass}__type-filter`}
              variant="table-filter"
              value={type}
              options={TYPE_FILTERS}
              onChange={(option) =>
                setType((option?.value as CustomNotificationType | "") ?? "")
              }
            />
          </div>
        )}
        emptyComponent={() =>
          // On an error the table stays, with its filter, so that the filter can be changed.
          isError ? (
            <DataError description="The notifications could not be loaded." />
          ) : (
            <EmptyState
              header={type ? "Nothing of this type" : EMPTY[show].header}
              info={
                type
                  ? `No "${TYPE_LABELS[type]}" entry under "${
                      FILTERS.find((f) => f.value === show)?.label
                    }".`
                  : EMPTY[show].info
              }
            />
          )
        }
      />
    </>
  );
};

// --- Automatic runs tab ---

const RunsTab = ({ canEdit }: { canEdit: boolean }) => {
  const queryClient = useQueryClient();
  const { data: runs, isLoading, isError } = useQuery<
    { runs: ICustomScriptRun[] },
    Error,
    ICustomScriptRun[]
  >(["custom-script-runs"], () => customNotificationsAPI.runs(), {
    select: (data) => data.runs ?? [],
    refetchInterval: 60 * 1000,
  });
  const { data: automation } = useQuery<ICustomAutomationOverview, Error>(
    AUTOMATION_QUERY_KEY,
    () => customAutomationAPI.overview()
  );

  const { mutate: setEnabled, isLoading: isSwitching } = useMutation(
    (enabled: boolean) => customAutomationAPI.setEnabled(enabled),
    {
      onSuccess: (resp) => {
        notify.success(
          resp.enabled
            ? "Automatic script runs are on."
            : "Automatic script runs are off. Policies set to notify still notify."
        );
        queryClient.setQueryData(AUTOMATION_QUERY_KEY, resp);
      },
      onError: (err) => {
        notify.error(getErrorReason(err) || "Couldn't change the switch.", {
          response: err,
        });
      },
    }
  );

  if (isLoading) return <Spinner />;
  if (isError || !runs) {
    return <DataError description="The script runs could not be loaded." />;
  }

  return (
    <>
      {automation && (
        <Slider
          className={`${baseClass}__switch`}
          value={automation.enabled}
          onChange={() => setEnabled(!automation.enabled)}
          activeText="Automatic script runs are on"
          inactiveText="Automatic script runs are off"
          ariaLabel="Automatic script runs"
          disabled={!canEdit || isSwitching}
          helpText="Off stops every script a failing policy would start, for all policies. Scripts you start yourself still run."
        />
      )}
      <TableContainer
        className={`${baseClass}__table`}
        isLoading={false}
        columnConfigs={runColumns}
        data={runs}
        defaultSortHeader="queued_at"
        defaultSortDirection="desc"
        resultsTitle="runs"
        showMarkAllPages={false}
        isAllPagesSelected={false}
        isClientSidePagination
        disableMultiRowSelect
        disableHighlightOnHover
        renderCount={() =>
          runs.length ? <TableCount name="runs" count={runs.length} /> : null
        }
        emptyComponent={() => (
          <EmptyState
            header="No runs yet"
            info="Scripts that run because a device failed a policy, and the BitLocker scripts, are listed here."
          />
        )}
      />
    </>
  );
};

// --- Page ---

interface INotificationsPageProps {
  router: InjectedRouter;
  location: { pathname: string };
}

const NotificationsPage = ({ router, location }: INotificationsPageProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const canEdit = !!(isGlobalAdmin || isGlobalMaintainer);
  const showRuns = location?.pathname?.replace(/\/$/, "").endsWith("/runs");

  const { data: count } = useQuery<{ open: number }, Error>(
    OPEN_COUNT_QUERY_KEY,
    () => customNotificationsAPI.count(),
    { staleTime: 30 * 1000, retry: false }
  );

  return (
    <MainContent className={baseClass}>
      <div className={`${baseClass}__header-wrap`}>
        <div className={`${baseClass}__header`}>
          <h1>Notifications</h1>
        </div>
        <PageDescription content="What needs a look, and a record of what Fleet did by itself." />
      </div>
      <TabNav>
        <Tabs
          selectedIndex={showRuns ? 1 : 0}
          onSelect={(index) =>
            router.push(index === 1 ? RUNS_PATH : NOTIFICATIONS_PATH)
          }
        >
          <TabList>
            <Tab>
              <TabText count={count?.open} countVariant="alert">
                Notifications
              </TabText>
            </Tab>
            <Tab>
              <TabText>Automatic runs</TabText>
            </Tab>
          </TabList>
        </Tabs>
      </TabNav>
      {showRuns ? (
        <RunsTab canEdit={canEdit} />
      ) : (
        <NotificationsTab canEdit={canEdit} />
      )}
    </MainContent>
  );
};

export default NotificationsPage;
