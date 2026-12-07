// CUSTOM: lock. The "Lock device" dialog of a host (Actions dropdown, admins only). The
// admin types the device's name to confirm; the device then checks that the recovery key
// Fleet holds opens its drive, and restarts into the BitLocker recovery screen. Until the
// device has picked the request up, the same dialog withdraws it; once it is locked, the
// dialog says how to unlock it. What is said about a request's state are the server's
// words: only the server knows whether the device has it already.
import React, { useState } from "react";
import { useMutation, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import InputField from "components/forms/fields/InputField";
import InfoBanner from "components/InfoBanner";
import Modal from "components/Modal";
import Spinner from "components/Spinner";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";

import customLockAPI, {
  ICustomLockOverview,
  lockQueryKey,
} from "./customLockAPI";
import { formatLockDate, isLocked, useLockStatus } from "./LockStatus";

const baseClass = "custom-lock";

interface ILockDeviceModalProps {
  /** The host as shown in the host header. */
  host: { id: number; display_name?: string; status?: string };
  onExit: () => void;
}

const LockDeviceModal = ({ host, onExit }: ILockDeviceModalProps) => {
  const queryClient = useQueryClient();
  const hostId = host.id;
  const queryKey = lockQueryKey(hostId);
  const isOffline = host.status !== "online";
  const { data, isLoading, error } = useLockStatus(hostId);

  const [typed, setTyped] = useState("");

  const onDone = async (resp: ICustomLockOverview) => {
    await queryClient.cancelQueries(queryKey);
    queryClient.setQueryData(queryKey, resp);
  };
  const onFailed = (fallback: string) => (err: unknown) => {
    notify.error(getErrorReason(err) || fallback, { response: err });
    queryClient.invalidateQueries(queryKey);
  };

  const { mutate: lock, isLoading: isLocking } = useMutation(
    () => customLockAPI.lock(hostId, typed),
    {
      onSuccess: async (resp) => {
        setTyped("");
        await onDone(resp);
      },
      onError: onFailed("Couldn't request the lock. Please try again."),
    }
  );
  const { mutate: withdraw, isLoading: isWithdrawing } = useMutation(
    () => customLockAPI.cancel(hostId),
    {
      onSuccess: async (resp) => {
        notify.success(resp.latest?.detail || "The lock was withdrawn.");
        await onDone(resp);
      },
      onError: onFailed("Couldn't withdraw the lock."),
    }
  );

  const name = data?.name || host.display_name || "";
  const latest = data?.latest ?? null;
  const device = <b>{name || "This device"}</b>;

  const close = (label = "Close") => (
    <div className="modal-cta-wrap">
      <Button onClick={onExit}>{label}</Button>
    </div>
  );

  const renderPickedUp = () => (
    <div className={`${baseClass}__result`}>
      <div className={`${baseClass}__waiting`} role="status">
        <Spinner size="x-small" centered={false} delay={0} />
        <span>Waiting for {device} to answer...</span>
      </div>
      {latest?.detail && <p>{latest.detail}</p>}
      <p className={`${baseClass}__help`}>
        The device checks first that the recovery key Fleet holds opens its
        drive, and says so here. Then it restarts.
      </p>
      {close()}
    </div>
  );

  const renderPending = () => (
    <div className={`${baseClass}__result`}>
      <div className={`${baseClass}__waiting`} role="status">
        <Spinner size="x-small" centered={false} delay={0} />
        <span>Waiting for {device} to pick up the lock...</span>
      </div>
      <p className={`${baseClass}__help`}>
        {isOffline
          ? "This device is offline. It locks itself the next time it connects to Fleet, whenever that is. Until it has picked the lock up, the lock can be withdrawn."
          : "This usually takes less than a minute. The device checks first that the recovery key Fleet holds opens its drive, and says so here. Once it has picked the lock up, it can no longer be withdrawn."}
      </p>
      <div className="modal-cta-wrap">
        <Button onClick={onExit} disabled={isWithdrawing}>
          Close
        </Button>
        {data?.can_lock && latest?.can_withdraw && (
          <Button
            variant="secondary"
            onClick={() => withdraw()}
            isLoading={isWithdrawing}
            disabled={isWithdrawing}
          >
            Withdraw the lock
          </Button>
        )}
      </div>
    </div>
  );

  const renderLocked = () => (
    <div className={`${baseClass}__result`}>
      {latest?.status === "locked" ? (
        <p>
          {device} was locked on {formatLockDate(latest.locked_at)}
          {latest.requested_by ? ` by ${latest.requested_by}` : ""}.{" "}
          {latest.not_restarted
            ? "It asks for its BitLocker recovery key from its next restart on."
            : "It shows the BitLocker recovery screen and only starts with its recovery key."}
        </p>
      ) : (
        <p>
          {device} had a lock and did not say what became of it. It may be
          locked.
        </p>
      )}
      {latest?.detail && (
        <InfoBanner color="yellow">{latest.detail}</InfoBanner>
      )}
      <div>
        <b>To unlock it</b>
        <ol className={`${baseClass}__points`}>
          <li>
            Show the key in the <b>BitLocker recovery key</b> card on this page
            {latest?.recovery_key_id ? (
              <>
                {" "}
                (key ID{" "}
                <span className={`${baseClass}__key-id`}>
                  {latest.recovery_key_id}
                </span>
                ; the recovery screen shows the same ID)
              </>
            ) : null}
            .
          </li>
          <li>Type it at the device. Windows starts as usual.</li>
          <li>
            Nothing else: when the device reports to Fleet again, Fleet puts its
            automatic start back and replaces the key with a new one.
          </li>
        </ol>
      </div>
      <p className={`${baseClass}__help`}>
        Until then the device asks for the key at every start. Do not delete the
        device in Fleet: its key would only be left in the archive.
      </p>
      {close("Done")}
    </div>
  );

  const renderForm = (overview: ICustomLockOverview) => {
    if (!overview.supported || !overview.can_lock) {
      return (
        <>
          <p>
            {overview.supported
              ? "Only admins can lock a device."
              : "Locking a device from Fleet is only available for Windows devices for now."}
          </p>
          {close()}
        </>
      );
    }
    if (overview.key_problem) {
      return (
        <div className={`${baseClass}__result`}>
          <p>{device} cannot be locked right now.</p>
          <InfoBanner color="yellow">{overview.key_problem}</InfoBanner>
          <p className={`${baseClass}__help`}>
            A locked device only starts with its recovery key, so Fleet locks a
            device only while it holds that key and can show it.
          </p>
          {close()}
        </div>
      );
    }
    return (
      <form
        className={`${baseClass}__form`}
        onSubmit={(e) => {
          e.preventDefault();
          if (typed.trim() === name) lock();
        }}
      >
        {latest &&
          (latest.status === "failed" || latest.status === "canceled") && (
            <InfoBanner color="yellow">
              The last lock asked for here did not happen. {latest.detail}
            </InfoBanner>
          )}
        <p>
          This restarts {device} into the BitLocker recovery screen, about half
          a minute after it gets the request and without a warning to whoever is
          using it. Unsaved work is lost. From then on it only starts with its
          recovery key, which is on this page.
        </p>
        {overview.serial && (
          <p className={`${baseClass}__serial`}>
            Serial number: <b>{overview.serial}</b>
          </p>
        )}
        <ul className={`${baseClass}__points`}>
          <li>
            Nothing on the device is removed, and it can be undone: type the
            recovery key at the device, and Fleet does the rest when the device
            reports again (it also replaces the key).
          </li>
          <li>
            The device first checks that the key Fleet holds opens its drive. If
            not, nothing is changed and you see the reason here.
          </li>
          {isOffline && (
            <li>
              This device is offline. It locks itself the next time it connects
              to Fleet, whenever that is. Until then you can withdraw the lock.
            </li>
          )}
        </ul>
        <InputField
          name="custom-lock-confirm"
          label={
            <>
              Type <b>{name}</b> to confirm
            </>
          }
          value={typed}
          onChange={(value: string) => setTyped(value)}
          disabled={isLocking}
          blockAutoComplete
        />
        <div className="modal-cta-wrap">
          <Button
            type="submit"
            variant="alert"
            isLoading={isLocking}
            disabled={isLocking || !name || typed.trim() !== name}
          >
            Lock device
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isLocking}>
            Cancel
          </Button>
        </div>
      </form>
    );
  };

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    if (!data) {
      return (
        <>
          <InfoBanner color="yellow">
            {getErrorReason(error) ||
              "Couldn't load this device's lock state. Close this window and try again."}
          </InfoBanner>
          {close()}
        </>
      );
    }
    if (latest?.status === "pending") {
      return latest.picked_up_at ? renderPickedUp() : renderPending();
    }
    if (isLocked(latest)) return renderLocked();
    return renderForm(data);
  };

  return (
    <Modal title="Lock device" onExit={onExit} className={baseClass}>
      {renderBody()}
    </Modal>
  );
};

export default LockDeviceModal;
