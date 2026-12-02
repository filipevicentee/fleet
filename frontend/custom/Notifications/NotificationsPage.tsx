/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: notifications. The Notifications page. First tab: what IT should know about
// (a device fails a policy, a fix did not help, a script failed, a check is not answering,
// plus a record of shown recovery keys and new devices). Second tab: every script our
// Fleet ran on a device by itself or from one of our buttons, and the one switch that
// turns automatic runs off.

import customAutomationAPI, {
  ICustomAutomationOverview,
} from "custom/PolicyAutomation/customAutomationAPI";
import React, { useContext, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { InjectedRouter, Link } from "react-router";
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
import PATHS from "router/paths";

import customNotificationsAPI, {
  CustomNotificationFilter,
  CustomNotificationType,
  ICustomNotification,
  ICustomNotificationsResponse,
  ICustomScriptRun,
} from "./customNotificationsAPI";
import { OPEN_COUNT_QUERY_KEY } from "./NavBadge";
import { AUTOMATION_QUERY_KEY, NOTIFICATIONS_PATH, RUNS_PATH } from "./paths";

const baseClass = "custom-notifications";

export const TYPE_LABELS: Record<CustomNotificationType, string> = {
  policy_failed: "Policy failed",
  fix_did_not_help: "Fix did not help",
  script_failed: "Script failed",
  check_not_answering: "Check not answering",
  recovery_key_shown: "Recovery key shown",
  new_device: "New device added",
};

const FILTERS: { value: CustomNotificationFilter; label: string }[] = [
  { value: "attention", label: "Needs attention" },
  { value: "info", label: "Information" },
  { value: "closed", label: "Closed" },
  { value: "all", label: "All" },
];

const EMPTY: Record<
  CustomNotificationFilter,
  { header: string; info: string }
> = {
  attention: {
    header: "Nothing needs attention",
    info:
      "A device that fails a policy set to notify, a fix that did not help, a script that failed or a check that is not answering shows up here.",
  },
  info: {
    header: "Nothing yet",
    info: "New devices and shown recovery keys are recorded here.",
  },
  closed: {
    header: "Nothing closed yet",
    info: "Notifications that were resolved or marked as done are kept here.",
  },
  all: { header: "No notifications", info: "Nothing has happened yet." },
};

interface ICell<T, V = string> {
  cell: { value: V };
  row: { original: T };
}

const Device = ({
  id,
  name,
  exists,
}: {
  id: number;
  name: string;
  exists: boolean;
}) =>
  exists ? (
    <Link to={PATHS.HOST_DETAILS(id)}>{name}</Link>
  ) : (
    <span title="This device was deleted from Fleet">
      {name || "A deleted device"}
    </span>
  );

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
    default:
      return <>{device}</>;
  }
};

// --- Notifications tab ---

const NotificationsTab = ({ canEdit }: { canEdit: boolean }) => {
  const queryClient = useQueryClient();
  const [show, setShow] = useState<CustomNotificationFilter>("attention");

  const { data, isLoading, isError } = useQuery<
    ICustomNotificationsResponse,
    Error
  >(["custom-notifications", show], () => customNotificationsAPI.list(show), {
    keepPreviousData: true,
    refetchInterval: 60 * 1000,
  });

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
    <TableContainer
      className={`${baseClass}__table`}
      isLoading={false}
      columnConfigs={columns}
      data={rows}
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
        <DropdownWrapper
          name="custom-notifications-show"
          ariaLabel="Show"
          className={`${baseClass}__filter`}
          variant="table-filter"
          value={show}
          options={FILTERS}
          onChange={(option) =>
            setShow((option?.value as CustomNotificationFilter) ?? "attention")
          }
        />
      )}
      emptyComponent={() =>
        // On an error the table stays, with its filter, so that the filter can be changed.
        isError ? (
          <DataError description="The notifications could not be loaded." />
        ) : (
          <EmptyState header={EMPTY[show].header} info={EMPTY[show].info} />
        )
      }
    />
  );
};

// --- Automatic runs tab ---

export const runResult = (run: ICustomScriptRun) => {
  if (!run.finished_at) return "Waiting for the device";
  if (run.exit_code === null) return "Canceled";
  return run.exit_code === 0 ? "Ran" : `Failed (exit code ${run.exit_code})`;
};

export const runStartedBy = (run: ICustomScriptRun) => {
  switch (run.source) {
    case "policy":
      return `Policy: ${run.policy_name || "deleted policy"}`;
    case "user":
      return run.user_email || "A user";
    default:
      return "Fleet, as a follow-up";
  }
};

const runColumns = [
  {
    title: "When",
    Header: "When",
    accessor: "queued_at",
    disableSortBy: true,
    Cell: (props: ICell<ICustomScriptRun>) => (
      <HumanTimeDiffWithDateTip timeString={props.cell.value} />
    ),
  },
  {
    title: "Device",
    Header: "Device",
    accessor: "host_name",
    disableSortBy: true,
    Cell: (props: ICell<ICustomScriptRun>) => (
      <Device
        id={props.row.original.host_id}
        name={props.cell.value}
        exists={props.row.original.host_exists}
      />
    ),
  },
  {
    title: "Script",
    Header: "Script",
    accessor: "script_name",
    disableSortBy: true,
    // Not Fleet's TextCell: that cuts a long name short, and these are worth reading in full.
    Cell: (props: ICell<ICustomScriptRun>) => (
      <span className={`${baseClass}__wrap`}>{props.cell.value}</span>
    ),
  },
  {
    title: "Started by",
    Header: "Started by",
    accessor: "source",
    disableSortBy: true,
    Cell: (props: ICell<ICustomScriptRun>) => (
      <span className={`${baseClass}__wrap`}>
        {runStartedBy(props.row.original)}
      </span>
    ),
  },
  {
    title: "Result",
    Header: "Result",
    accessor: "id",
    id: "result",
    disableSortBy: true,
    Cell: (props: ICell<ICustomScriptRun, number>) => (
      <div className={`${baseClass}__what`}>
        <span>{runResult(props.row.original)}</span>
        {props.row.original.summary && (
          <span
            className={`${baseClass}__detail`}
            title={props.row.original.summary}
          >
            {props.row.original.summary}
          </span>
        )}
      </div>
    ),
  },
];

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
