// CUSTOM: hostactions. "Restart" and "Shut down" in the host page's Actions dropdown.
// Each runs a built-in script on the device (the server picks the macOS or the Windows
// one), after a confirmation. Like "Change group", the entries are added to Fleet's
// dropdown by small hooks, and the dialog lives in a component next to the host's name.
import React, { useEffect, useState } from "react";
import { useMutation, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { IDropdownOption } from "interfaces/dropdownOption";
import { getErrorReason } from "interfaces/errors";

import { Quiet } from "../Groups/GroupCells";

import hostActionsAPI, { HostQuickAction } from "./hostActionsAPI";

interface IQuickAction {
  action: HostQuickAction;
  /** The dropdown entry and the dialog's title and button. */
  label: string;
  /** "<device> ..." */
  happens: string;
  /** "The ... happens the next time it connects" */
  noun: string;
}

const QUICK_ACTIONS: Record<string, IQuickAction> = {
  customRestart: {
    action: "restart",
    label: "Restart",
    happens: "restarts",
    noun: "restart",
  },
  customShutdown: {
    action: "shutdown",
    label: "Shut down",
    happens: "shuts down",
    noun: "shutdown",
  },
};

/** Fleet's own "Run script" entry. Whoever gets it, on a device that can run scripts, gets ours. */
const RUN_SCRIPT = "runScript";
const SUPPORTED_PLATFORMS = ["darwin", "windows"];

const dialogListeners = new Set<(value: string) => void>();

/**
 * Hooked into the host page's Actions dropdown: adds our entries right after "Run script",
 * and only where Fleet offers that one (same people, same devices).
 */
export const addHostQuickActions = (
  options: IDropdownOption[],
  hostPlatform: string
) => {
  const at = options.findIndex((o) => o.value === RUN_SCRIPT);
  if (at < 0 || !SUPPORTED_PLATFORMS.includes(hostPlatform)) return;
  if (options.some((o) => String(o.value) in QUICK_ACTIONS)) return;
  options.splice(
    at + 1,
    0,
    ...Object.entries(QUICK_ACTIONS).map(([value, { label }]) => ({
      label,
      value,
      disabled: !!options[at].disabled,
    }))
  );
};

/** Hooked into the same dropdown: our entries open our dialog, every other one goes on to Fleet. */
export const withHostQuickActions = (onSelect: (value: string) => void) => (
  value: string
) => {
  if (value in QUICK_ACTIONS) dialogListeners.forEach((l) => l(value));
  else onSelect(value);
};

interface IHostQuickActionsProps {
  /** The host as shown in the host header (`summaryData`). */
  host: { id: number; display_name?: string; status?: string };
  deviceUser?: boolean;
}

/** The host page's lists of what ran and what is queued on the host. */
const isHostActivityQuery = ({ queryKey }: { queryKey: unknown }) => {
  const key: unknown = Array.isArray(queryKey) ? queryKey[0] : undefined;
  if (!key || typeof key !== "object") return false;
  const { scope } = key as { scope?: unknown };
  return scope === "past-activities" || scope === "upcoming-activities";
};

const HostQuickActionsInner = ({
  host,
  deviceUser,
}: IHostQuickActionsProps) => {
  const queryClient = useQueryClient();
  const [picked, setPicked] = useState<IQuickAction | null>(null);
  const hostId = host?.id;
  const enabled = !deviceUser && !!hostId;

  useEffect(() => {
    if (!enabled) return undefined;
    const open = (value: string) => setPicked(QUICK_ACTIONS[value] ?? null);
    dialogListeners.add(open);
    return () => {
      dialogListeners.delete(open);
    };
  }, [enabled]);

  const name = host?.display_name || "This device";
  const { mutate: run, isLoading } = useMutation(
    (action: HostQuickAction) => hostActionsAPI.run(hostId, action),
    {
      onSuccess: () => {
        notify.success(`${picked?.label} requested for ${name}.`);
        // The run shows up in the host's activity.
        queryClient.invalidateQueries({ predicate: isHostActivityQuery });
        setPicked(null);
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) ||
            `Couldn't request the ${picked?.noun}. Please try again.`,
          { response: err }
        );
      },
    }
  );

  if (!enabled || !picked) return null;

  const close = () => setPicked(null);
  return (
    <Modal title={picked.label} onExit={close}>
      <>
        <p>
          <strong>{name}</strong> {picked.happens} one minute after it gets the
          request. Whoever is using it sees a warning first, and unsaved work is
          lost.
        </p>
        {host.status !== "online" && (
          <p>
            This device is offline. The {picked.noun} happens the next time it
            connects to Fleet, which can be much later.
          </p>
        )}
        <div className="modal-cta-wrap">
          <Button
            onClick={() => run(picked.action)}
            isLoading={isLoading}
            disabled={isLoading}
          >
            {picked.label}
          </Button>
          <Button variant="secondary" onClick={close} disabled={isLoading}>
            Cancel
          </Button>
        </div>
      </>
    </Modal>
  );
};

/** Shows nothing until an action is picked from the dropdown; then the confirmation. */
export const HostQuickActions = (props: IHostQuickActionsProps) => (
  <Quiet>
    <HostQuickActionsInner {...props} />
  </Quiet>
);
