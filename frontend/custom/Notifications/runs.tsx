/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: notifications. How a script run of ours is shown in a table: on the
// Notifications page ("Automatic runs") and on a policy's own page ("Automation runs").

import React from "react";
import { Link } from "react-router";

import { HumanTimeDiffWithDateTip } from "components/HumanTimeDiffWithDateTip";
import PATHS from "router/paths";

import { ICustomScriptRun } from "./customNotificationsAPI";

const baseClass = "custom-notifications";

export interface ICell<T, V = string> {
  cell: { value: V };
  row: { original: T };
}

/** A device's name, as a link while the device is still in Fleet. */
export const Device = ({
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
    case "device":
      return run.user_email
        ? `${run.user_email}, at the device`
        : "The device's user";
    default:
      return "Fleet, as a follow-up";
  }
};

const whenColumn = {
  title: "When",
  Header: "When",
  accessor: "queued_at",
  disableSortBy: true,
  Cell: (props: ICell<ICustomScriptRun>) => (
    <HumanTimeDiffWithDateTip timeString={props.cell.value} />
  ),
};

const deviceColumn = {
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
};

const scriptColumn = {
  title: "Script",
  Header: "Script",
  accessor: "script_name",
  disableSortBy: true,
  // Not Fleet's TextCell: that cuts a long name short, and these are worth reading in full.
  Cell: (props: ICell<ICustomScriptRun>) => (
    <span className={`${baseClass}__wrap`}>{props.cell.value}</span>
  ),
};

const startedByColumn = {
  title: "Started by",
  Header: "Started by",
  accessor: "source",
  disableSortBy: true,
  Cell: (props: ICell<ICustomScriptRun>) => (
    <span className={`${baseClass}__wrap`}>
      {runStartedBy(props.row.original)}
    </span>
  ),
};

const resultColumn = {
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
};

/** Every run, whoever started it. */
export const runColumns = [
  whenColumn,
  deviceColumn,
  scriptColumn,
  startedByColumn,
  resultColumn,
];

/** The runs one policy started: who started them goes without saying. */
export const policyRunColumns = [
  whenColumn,
  deviceColumn,
  scriptColumn,
  resultColumn,
];
