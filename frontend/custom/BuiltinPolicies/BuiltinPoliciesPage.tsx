/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: builtinpolicies. The Built-in policies page: the policies that come with the
// server, in sets. A set is turned on or off as a whole; nothing here can be edited.
// Turned on, its policies are ordinary policies on the Policies page.
import React, { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { Link } from "react-router";

import BackButton from "components/BackButton";
import Button from "components/buttons/Button";
import Card from "components/Card";
import DataError from "components/DataError";
import EmptyState from "components/EmptyState";
import Slider from "components/forms/fields/Slider";
import MainContent from "components/MainContent";
import Modal from "components/Modal";
import PageDescription from "components/PageDescription";
import Spinner from "components/Spinner";
import TableContainer from "components/TableContainer";
import PlatformCell from "components/TableContainer/DataTable/PlatformCell";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";
import { isQueryablePlatform } from "interfaces/platform";
import PATHS from "router/paths";
import { monthDayYearFormat } from "utilities/date_format";

import { publishBuiltinPolicies } from "./BuiltinMarks";
import customBuiltinPoliciesAPI, {
  ICustomBuiltinPolicies,
  ICustomBuiltinPolicy,
  ICustomBuiltinSet,
} from "./customBuiltinPoliciesAPI";
import { BUILTIN_POLICIES_QUERY_KEY } from "./paths";

const baseClass = "custom-builtin-policies";

interface ICell {
  cell: { value: string };
  row: { original: ICustomBuiltinPolicy };
}

const columns = [
  {
    title: "Policy",
    Header: "Policy",
    accessor: "name",
    disableSortBy: true,
    Cell: ({ row: { original } }: ICell) =>
      original.policy_id ? (
        <Link
          className={`${baseClass}__policy-link`}
          to={PATHS.POLICY_DETAILS(original.policy_id)}
        >
          {original.name}
        </Link>
      ) : (
        <span>{original.name}</span>
      ),
  },
  {
    title: "Platform",
    Header: "Platform",
    accessor: "platform",
    disableSortBy: true,
    Cell: ({ cell }: ICell) => (
      <PlatformCell
        platforms={cell.value
          .split(",")
          .map((p) => p.trim())
          .filter(isQueryablePlatform)}
      />
    ),
  },
  {
    title: "What it checks",
    Header: "What it checks",
    accessor: "description",
    disableSortBy: true,
    Cell: ({ cell }: ICell) => (
      <span className={`${baseClass}__wrap`}>{cell.value}</span>
    ),
  },
  {
    title: "On failure, at first",
    Header: "On failure, at first",
    accessor: "on_failure",
    disableSortBy: true,
    Cell: ({ cell }: ICell) => (
      <span className={`${baseClass}__wrap`}>{cell.value}</span>
    ),
  },
];

const policyWord = (set: ICustomBuiltinSet) =>
  set.policies.length === 1 ? "policy" : "policies";

interface ITurnOffModalProps {
  set: ICustomBuiltinSet;
  isBusy: boolean;
  onConfirm: () => void;
  onExit: () => void;
}

const TurnOffModal = ({
  set,
  isBusy,
  onConfirm,
  onExit,
}: ITurnOffModalProps) => (
  <Modal
    title={`Turn off ${set.name}`}
    onExit={onExit}
    onEnter={onConfirm}
    className={`${baseClass}__modal`}
  >
    <>
      <p>
        {set.policies.length === 1
          ? "This policy is deleted from the Policies page:"
          : `These ${set.policies.length} policies are deleted from the Policies page:`}
      </p>
      <ul className={`${baseClass}__modal-list`}>
        {set.policies.map((p) => (
          <li key={p.key}>{p.name}</li>
        ))}
      </ul>
      <p>
        Their results, their groups and their &ldquo;On failure&rdquo; settings
        go with them. Nothing changes on the devices. Turned on again, the{" "}
        {policyWord(set)} start fresh: in no group, and with results as devices
        report.
      </p>
      <div className="modal-cta-wrap">
        <Button
          variant="alert"
          onClick={onConfirm}
          isLoading={isBusy}
          disabled={isBusy}
        >
          Turn off
        </Button>
        <Button variant="secondary" onClick={onExit} disabled={isBusy}>
          Cancel
        </Button>
      </div>
    </>
  </Modal>
);

interface ISetCardProps {
  set: ICustomBuiltinSet;
  canEdit: boolean;
  isBusy: boolean;
  onSwitch: (set: ICustomBuiltinSet) => void;
}

const SetCard = ({ set, canEdit, isBusy, onSwitch }: ISetCardProps) => (
  <Card className={`${baseClass}__set`} paddingSize="xlarge">
    <div className={`${baseClass}__set-header`}>
      <div className={`${baseClass}__set-text`}>
        <h2>{set.name}</h2>
        <p>{set.description}</p>
      </div>
      <Slider
        className={`${baseClass}__switch`}
        value={set.enabled}
        onChange={() => onSwitch(set)}
        activeText="On"
        inactiveText="Off"
        ariaLabel={`${set.name} policies`}
        disabled={!canEdit || isBusy}
      />
    </div>
    <TableContainer
      className={`${baseClass}__table`}
      isLoading={false}
      columnConfigs={columns}
      data={set.policies}
      resultsTitle="policies"
      showMarkAllPages={false}
      isAllPagesSelected={false}
      disablePagination
      disableMultiRowSelect
      disableHighlightOnHover
      disableCount
      disableTableHeader
      emptyComponent={() => <EmptyState header="No policies in this set" />}
    />
    {set.updated_at && (
      <p className={`${baseClass}__changed`}>
        Turned {set.enabled ? "on" : "off"}
        {set.updated_by ? ` by ${set.updated_by}` : ""} on{" "}
        {monthDayYearFormat(set.updated_at)}
      </p>
    )}
  </Card>
);

const BuiltinPoliciesPage = () => {
  const queryClient = useQueryClient();
  const [turningOff, setTurningOff] = useState<ICustomBuiltinSet | null>(null);

  const { data, isLoading, isError } = useQuery<ICustomBuiltinPolicies, Error>(
    BUILTIN_POLICIES_QUERY_KEY,
    () => customBuiltinPoliciesAPI.overview(),
    { refetchOnWindowFocus: false, onSuccess: publishBuiltinPolicies }
  );

  const { mutate: setEnabled, isLoading: isBusy } = useMutation(
    ({ set, enabled }: { set: ICustomBuiltinSet; enabled: boolean }) =>
      customBuiltinPoliciesAPI.setEnabled(set.key, enabled),
    {
      onSuccess: (resp, { set, enabled }) => {
        notify.success(
          enabled
            ? `${set.name} is on. Its ${policyWord(
                set
              )} are on the Policies page and apply to every device until you put them in a group.`
            : `${set.name} is off. Its ${policyWord(set)} were deleted.`
        );
        queryClient.setQueryData(BUILTIN_POLICIES_QUERY_KEY, resp);
        publishBuiltinPolicies(resp);
        // What our other pieces know about policies has changed with it.
        queryClient.invalidateQueries(["custom-automation"]);
        queryClient.invalidateQueries(["custom-group-assignments"]);
        queryClient.invalidateQueries(["custom-group"]);
      },
      onError: (err) => {
        notify.error(getErrorReason(err) || "Couldn't change the switch.", {
          response: err,
        });
        queryClient.invalidateQueries(BUILTIN_POLICIES_QUERY_KEY);
      },
      onSettled: () => setTurningOff(null),
    }
  );

  const onSwitch = (set: ICustomBuiltinSet) => {
    if (set.enabled) {
      setTurningOff(set);
    } else {
      setEnabled({ set, enabled: true });
    }
  };

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    if (isError || !data) {
      return (
        <DataError description="The built-in policies could not be loaded." />
      );
    }
    return (
      <div className={`${baseClass}__sets`}>
        {data.sets.map((set) => (
          <SetCard
            key={set.key}
            set={set}
            canEdit={data.can_edit}
            isBusy={isBusy}
            onSwitch={onSwitch}
          />
        ))}
      </div>
    );
  };

  return (
    <MainContent className={baseClass}>
      <div className={`${baseClass}__header-wrap`}>
        <BackButton text="Back to policies" path={PATHS.MANAGE_POLICIES} />
        <div className={`${baseClass}__header`}>
          <h1>Built-in policies</h1>
        </div>
        <PageDescription content="Policies that come with this server. Turn a set on and its policies appear on the Policies page, where they can be put in groups but not edited or deleted." />
      </div>
      {renderBody()}
      {turningOff && (
        <TurnOffModal
          set={turningOff}
          isBusy={isBusy}
          onConfirm={() => setEnabled({ set: turningOff, enabled: false })}
          onExit={() => setTurningOff(null)}
        />
      )}
    </MainContent>
  );
};

export default BuiltinPoliciesPage;
