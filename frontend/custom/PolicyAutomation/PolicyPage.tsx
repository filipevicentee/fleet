// CUSTOM: automation. What our policy automation adds to a policy's own page:
//   - "On failure" among the policy's properties, opening the same dialog as the column of
//     the policies list;
//   - the "Automation runs" section: the scripts our Fleet ran because a device failed
//     this policy. It stands where Fleet's own list of that name was, which in the free
//     version could only ever show Fleet's webhook and ticket automations. Its "Reset
//     policy" button is Fleet's, unchanged.

import customNotificationsAPI, {
  ICustomScriptRun,
} from "custom/Notifications/customNotificationsAPI";
import { policyRunColumns } from "custom/Notifications/runs";
import Quiet from "custom/Quiet";
import React, { useContext, useState } from "react";
import ReactDOM from "react-dom";
import { useMutation, useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import DataError from "components/DataError";
import DataSet from "components/DataSet";
import EmptyState from "components/EmptyState";
import TableContainer from "components/TableContainer";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { IPolicy, OtherAutomationType } from "interfaces/policy";
import PolicyResetModal from "pages/policies/details/components/PolicyResetModal";
import policiesAPI from "services/entities/policies";
import { pluralize } from "utilities/strings/stringUtils";

import {
  ICustomAutomationOverview,
  ICustomPolicyAutomation,
} from "./customAutomationAPI";
import {
  AutomationModal,
  automationSummary,
  useAutomation,
  waitLabel,
} from "./PolicyAutomation";

const baseClass = "custom-automation";
// Fleet's own classes for this section, so that ours looks the same.
const sectionClass = "policy-automations-activities-table";

type Settings = Omit<ICustomPolicyAutomation, "policy_id">;

/** The second line under "Run script": which script, and how long it gets. */
export const automationDetail = (
  settings: Settings | undefined,
  overview: ICustomAutomationOverview
) => {
  if (!settings || settings.action !== "script") return "";
  const name = (value: string) =>
    overview.scripts?.find((s) => s.value === value)?.name;
  const scripts = [settings.script_windows, settings.script_macos]
    .filter(Boolean)
    .map((value) => name(value) ?? "a script that no longer exists");
  return [...new Set(scripts), `wait ${waitLabel(settings.wait_minutes)}`].join(
    " · "
  );
};

const PolicyOnFailureInner = ({ policy }: { policy: IPolicy }) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const canEdit = !!(isGlobalAdmin || isGlobalMaintainer);
  const { data: overview } = useAutomation();
  const [isEditing, setIsEditing] = useState(false);

  // Our automation is for policies that apply to all fleets (the only kind in Fleet Free).
  if (!overview || policy.team_id != null) return null;
  const settings = overview.policies?.[String(policy.id)];
  const summary = automationSummary(settings);
  const detail = automationDetail(settings, overview);

  return (
    <>
      <DataSet
        className={`${baseClass}__on-failure`}
        title="On failure"
        value={
          <span className={`${baseClass}__on-failure-value`}>
            {canEdit ? (
              <Button
                variant="link"
                ariaLabel={`When a device fails this policy: ${summary}. Change`}
                onClick={() => setIsEditing(true)}
              >
                {summary}
              </Button>
            ) : (
              <span>{summary}</span>
            )}
            {detail && (
              <span className={`${baseClass}__on-failure-detail`}>
                {detail}
              </span>
            )}
          </span>
        }
      />
      {isEditing &&
        // Outside the list of properties, whose styles are meant for the properties.
        ReactDOM.createPortal(
          <AutomationModal
            policy={policy}
            overview={overview}
            onExit={() => setIsEditing(false)}
          />,
          document.body
        )}
    </>
  );
};

/** Policy page, among the policy's properties: what happens when a device fails it. */
export const PolicyOnFailure = (props: { policy?: IPolicy }) =>
  props.policy ? (
    <Quiet>
      <PolicyOnFailureInner policy={props.policy} />
    </Quiet>
  ) : null;

/** The props Fleet's page gives to the section this one stands in for. */
interface IPolicyRunsProps {
  policy: IPolicy;
  currentAutomatedPolicies: number[];
  otherAutomationType?: OtherAutomationType;
  canResetPolicy: boolean;
}

/** Policy page: the scripts our Fleet ran because a device failed this policy. */
const PolicyRuns = ({
  policy,
  currentAutomatedPolicies,
  otherAutomationType,
  canResetPolicy,
}: IPolicyRunsProps) => {
  const queryClient = useQueryClient();
  const [showResetModal, setShowResetModal] = useState(false);
  const runsKey = ["custom-script-runs", "policy", policy.id];

  const { data: runs, isLoading, isError } = useQuery<
    { runs: ICustomScriptRun[] },
    Error,
    ICustomScriptRun[]
  >(runsKey, () => customNotificationsAPI.runs(policy.id), {
    select: (data) => data.runs ?? [],
    refetchInterval: 60 * 1000,
    refetchOnWindowFocus: false,
  });
  const { data: overview } = useAutomation();

  const { mutate: resetPolicy, isLoading: isResetting } = useMutation(
    () => policiesAPI.reset(policy.id),
    {
      onSuccess: () => {
        notify.success("Policy reset successfully.");
        queryClient.invalidateQueries(runsKey);
        queryClient.invalidateQueries(["policy", policy.id]);
        setShowResetModal(false);
      },
      onError: (error) => {
        notify.error("Couldn't reset policy. Please try again.", {
          response: error,
        });
      },
    }
  );

  const count = runs?.length ?? 0;
  const runsScript =
    overview?.policies?.[String(policy.id)]?.action === "script";

  return (
    <div className={sectionClass}>
      <div
        className={`${sectionClass}__header ${sectionClass}__header--inline`}
      >
        <h2 className={`${sectionClass}__title`}>Automation runs</h2>
        <div className={`${sectionClass}__controls-row`}>
          {count > 0 && (
            <span className={`${sectionClass}__count`}>
              {count} {pluralize(count, "run")}
            </span>
          )}
          <div className={`${sectionClass}__controls`}>
            {canResetPolicy && (
              <Button
                variant="subdued"
                onClick={() => setShowResetModal(true)}
                icon="refresh"
                iconPosition="right"
              >
                Reset policy
              </Button>
            )}
          </div>
        </div>
      </div>
      {isError ? (
        <DataError description="Could not load automation runs." />
      ) : (
        <TableContainer
          className={`${baseClass}__runs`}
          columnConfigs={policyRunColumns}
          data={runs ?? []}
          isLoading={isLoading}
          defaultSortHeader="queued_at"
          defaultSortDirection="desc"
          resultsTitle="runs"
          disableTableHeader
          searchable={false}
          showMarkAllPages={false}
          isAllPagesSelected={false}
          isClientSidePagination
          disableMultiRowSelect
          disableHighlightOnHover
          emptyComponent={() => (
            <EmptyState
              header="No automation runs"
              info={
                runsScript
                  ? "A script that Fleet runs because a device fails this policy appears here."
                  : "This policy is not set to run a script when a device fails it. Change that under “On failure” above."
              }
            />
          )}
        />
      )}
      {showResetModal && (
        <PolicyResetModal
          policy={policy}
          currentAutomatedPolicies={currentAutomatedPolicies}
          otherAutomationType={otherAutomationType}
          isResetting={isResetting}
          onSubmit={() => resetPolicy()}
          onCancel={() => setShowResetModal(false)}
        />
      )}
    </div>
  );
};

export default PolicyRuns;
