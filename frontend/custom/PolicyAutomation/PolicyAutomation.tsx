/* eslint-disable react/prop-types */
// (table cell renderer, as in Fleet's own table configs)
// CUSTOM: automation. The "On failure" column of the policies list, and the dialog it
// opens: what happens when a device fails this policy. Fleet's own policy form and its
// "Automations" column (webhooks, tickets) are untouched.

import { AUTOMATION_QUERY_KEY, RUNS_PATH } from "custom/Notifications/paths";
import Quiet from "custom/Quiet";
import React, { useContext, useState } from "react";
import ReactDOM from "react-dom";
import { useMutation, useQuery, useQueryClient } from "react-query";
import { Link } from "react-router";

import Button from "components/buttons/Button";
import Checkbox from "components/forms/fields/Checkbox";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import Radio from "components/forms/fields/Radio";
import InfoBanner from "components/InfoBanner";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";

import customAutomationAPI, {
  CustomPolicyAction,
  CustomWhenExhausted,
  DEFAULT_AUTOMATION,
  ICustomAutomationOverview,
  ICustomPolicyAutomation,
  ICustomScriptChoice,
} from "./customAutomationAPI";

const baseClass = "custom-automation";

type Settings = Omit<ICustomPolicyAutomation, "policy_id">;

const WAITS: { minutes: number; label: string }[] = [
  { minutes: 15, label: "15 minutes" },
  { minutes: 30, label: "30 minutes" },
  { minutes: 60, label: "1 hour" },
  { minutes: 4 * 60, label: "4 hours" },
  { minutes: 12 * 60, label: "12 hours" },
  { minutes: 24 * 60, label: "1 day" },
  { minutes: 2 * 24 * 60, label: "2 days" },
  { minutes: 7 * 24 * 60, label: "7 days" },
];

export const waitLabel = (minutes: number) =>
  WAITS.find((w) => w.minutes === minutes)?.label ?? `${minutes} minutes`;

/** What the column shows for a policy. */
export const automationSummary = (a?: Settings) => {
  if (!a || a.action === "check") return "Check only";
  const paused = a.paused ? " (paused)" : "";
  if (a.action === "notify") return `Notify${paused}`;
  const attempts = a.attempts > 1 ? `, ${a.attempts} attempts` : "";
  return `Run script${attempts}${paused}`;
};

export const useAutomation = (enabled = true) =>
  useQuery<ICustomAutomationOverview, Error>(
    AUTOMATION_QUERY_KEY,
    () => customAutomationAPI.overview(),
    { staleTime: 30 * 1000, retry: false, refetchOnWindowFocus: false, enabled }
  );

const targets = (policyPlatforms: string, platform: string) => {
  const list = (policyPlatforms ?? "")
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  return list.length === 0 || list.includes(platform);
};

interface IPolicy {
  id: number;
  name: string;
  platform: string;
}

interface IAutomationModalProps {
  policy: IPolicy;
  overview: ICustomAutomationOverview;
  onExit: () => void;
}

export const AutomationModal = ({
  policy,
  overview,
  onExit,
}: IAutomationModalProps) => {
  const queryClient = useQueryClient();
  const saved: Settings =
    overview.policies?.[String(policy.id)] ?? DEFAULT_AUTOMATION;
  const [form, setForm] = useState<Settings>({ ...saved });
  const [scriptError, setScriptError] = useState("");

  const onWindows = targets(policy.platform, "windows");
  const onMac = targets(policy.platform, "darwin");

  const { mutate: save, isLoading: isSaving } = useMutation(
    (settings: Settings) => customAutomationAPI.setPolicy(policy.id, settings),
    {
      onSuccess: () => {
        notify.success("Saved. It applies from the devices' next check-in.");
        queryClient.invalidateQueries(AUTOMATION_QUERY_KEY);
        onExit();
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) || "Couldn't save. Please try again.",
          { response: err }
        );
      },
    }
  );

  const set = (patch: Partial<Settings>) => {
    setScriptError("");
    setForm((prev) => ({ ...prev, ...patch }));
  };

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const settings = {
      ...form,
      // A script chosen for a platform the policy no longer targets is dropped.
      script_windows: onWindows ? form.script_windows : "",
      script_macos: onMac ? form.script_macos : "",
    };
    if (
      settings.action === "script" &&
      !settings.script_windows &&
      !settings.script_macos
    ) {
      setScriptError("Choose a script");
      return;
    }
    save(settings);
  };

  const scriptOptions = (platform: ICustomScriptChoice["platform"]) => [
    { label: "No script", value: "" },
    ...(overview.scripts ?? [])
      .filter((s) => s.platform === platform)
      .map((s) => ({
        label: s.name,
        value: s.value,
        helpText: s.builtin ? "Built in" : "Saved script",
      })),
  ];

  const waits = WAITS.some((w) => w.minutes === form.wait_minutes)
    ? WAITS
    : [
        ...WAITS,
        { minutes: form.wait_minutes, label: waitLabel(form.wait_minutes) },
      ];

  const action = (
    value: CustomPolicyAction,
    label: string,
    helpText: string
  ) => (
    <Radio
      id={`custom-automation-${value}`}
      name="custom-automation-action"
      label={label}
      value={value}
      checked={form.action === value}
      onChange={() => set({ action: value })}
      helpText={helpText}
      disabled={isSaving}
    />
  );

  return (
    <Modal title="When a device fails" onExit={onExit}>
      <form className={`${baseClass}__form`} onSubmit={onSubmit}>
        <p className={`${baseClass}__policy`}>
          Policy: <b>{policy.name}</b>
        </p>
        {!overview.enabled && form.action === "script" && (
          <InfoBanner color="yellow">
            Automatic script runs are switched off for all policies. Switch them
            on under <Link to={RUNS_PATH}>Notifications → Automatic runs</Link>.
          </InfoBanner>
        )}
        <div className={`${baseClass}__actions`}>
          {action("check", "Check only", "It shows as failing, nothing else.")}
          {action(
            "notify",
            "Notify",
            "It appears on the Notifications page until the device passes."
          )}
          {action(
            "script",
            "Run a script",
            "The script runs on the device. If the device still fails afterwards, you are notified."
          )}
        </div>
        {form.action === "script" && (
          <>
            {onWindows && (
              <DropdownWrapper
                name="custom-automation-script-windows"
                label="Script for Windows"
                ariaLabel="Script for Windows"
                value={form.script_windows}
                options={scriptOptions("windows")}
                onChange={(option) =>
                  set({ script_windows: option?.value ?? "" })
                }
                error={scriptError || undefined}
                isDisabled={isSaving}
              />
            )}
            {onMac && (
              <DropdownWrapper
                name="custom-automation-script-macos"
                label="Script for macOS"
                ariaLabel="Script for macOS"
                value={form.script_macos}
                options={scriptOptions("darwin")}
                onChange={(option) =>
                  set({ script_macos: option?.value ?? "" })
                }
                error={(!onWindows && scriptError) || undefined}
                isDisabled={isSaving}
                helpText="Saved scripts are managed under Controls → Scripts."
              />
            )}
            {!onWindows && !onMac && (
              <p className={`${baseClass}__help`}>
                Scripts can only be run on Windows and macOS, and this policy
                targets neither.
              </p>
            )}
            <DropdownWrapper
              name="custom-automation-attempts"
              label="Attempts"
              ariaLabel="Attempts"
              value={String(form.attempts)}
              options={[1, 2, 3, 4, 5].map((n) => ({
                label: n === 1 ? "1 (run once)" : String(n),
                value: String(n),
              }))}
              onChange={(option) =>
                set({ attempts: Number(option?.value) || 1 })
              }
              isDisabled={isSaving}
              helpText="How many times the script may run for one failure."
            />
            <DropdownWrapper
              name="custom-automation-wait"
              label="Wait"
              ariaLabel="Wait"
              value={String(form.wait_minutes)}
              options={waits.map((w) => ({
                label: w.label,
                value: String(w.minutes),
              }))}
              onChange={(option) =>
                set({ wait_minutes: Number(option?.value) || 60 })
              }
              isDisabled={isSaving}
              helpText="How long the script gets to take effect before a device counts as still failing. Also the time between attempts."
            />
            <DropdownWrapper
              name="custom-automation-exhausted"
              label="When the attempts are used up"
              ariaLabel="When the attempts are used up"
              value={form.when_exhausted}
              options={[
                { label: "Notify", value: "notify" },
                { label: "Do nothing", value: "nothing" },
              ]}
              onChange={(option) =>
                set({
                  when_exhausted:
                    (option?.value as CustomWhenExhausted) ?? "notify",
                })
              }
              isDisabled={isSaving}
            />
          </>
        )}
        {form.action !== "check" && (
          <Checkbox
            name="custom-automation-paused"
            ariaLabel="Pause for this policy"
            value={form.paused}
            onChange={() => set({ paused: !form.paused })}
            disabled={isSaving}
            helpText="While paused, this policy only checks."
          >
            Pause for this policy
          </Checkbox>
        )}
        {form.action === "script" && (
          <p className={`${baseClass}__help`}>
            A script used here should be safe to run again, and should end with
            an error when it could not do its job: a failed run is reported at
            once.
          </p>
        )}
        <div className="modal-cta-wrap">
          <Button type="submit" isLoading={isSaving} disabled={isSaving}>
            Save
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSaving}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  );
};

const PolicyAutomationCellInner = ({ policy }: { policy: IPolicy }) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const canEdit = !!(isGlobalAdmin || isGlobalMaintainer);
  const { data: overview } = useAutomation();
  // The policy the dialog was opened for. Not the cell's own: if the table re-sorts while
  // the dialog is open, this cell is handed another policy.
  const [editing, setEditing] = useState<IPolicy | null>(null);

  if (!overview) return <span className="text-muted">---</span>;
  const settings = overview.policies?.[String(policy.id)];
  const summary = automationSummary(settings);
  const isDefault = !settings || settings.action === "check";

  if (!canEdit) {
    return (
      <span className={isDefault ? "text-muted" : undefined}>{summary}</span>
    );
  }
  return (
    <>
      <Button
        variant="link"
        className={`${baseClass}__cell`}
        ariaLabel={`When a device fails ${policy.name}: ${summary}. Change`}
        onClick={(e: React.MouseEvent) => {
          e.stopPropagation();
          setEditing(policy);
        }}
      >
        {summary}
      </Button>
      {editing &&
        // Outside the table: a dialog inside a table cell would be styled as cell content
        // (Fleet's tables restyle checkboxes, for one) and its clicks would count as
        // clicks on the row.
        ReactDOM.createPortal(
          // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/no-static-element-interactions
          <div onClick={(e) => e.stopPropagation()}>
            <AutomationModal
              key={editing.id}
              policy={editing}
              overview={overview}
              onExit={() => setEditing(null)}
            />
          </div>,
          document.body
        )}
    </>
  );
};

/** Policies list cell: what happens when a device fails the policy; click to change. */
export const PolicyAutomationCell = (props: { policy: IPolicy }) => (
  <Quiet>
    <PolicyAutomationCellInner {...props} />
  </Quiet>
);

/** Policies list column, added by a hook in PoliciesTableConfig.tsx. */
export const policyAutomationColumn = {
  title: "On failure",
  Header: "On failure",
  id: "custom_automation",
  disableSortBy: true,
  accessor: "id",
  Cell: (cellProps: { row: { original: IPolicy } }) => (
    <PolicyAutomationCell policy={cellProps.row.original} />
  ),
};
