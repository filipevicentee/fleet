// CUSTOM: erase. The "Erase device" dialog of a host (Actions dropdown, admins only). The
// admin types the device's name to confirm; the device then checks that Windows can erase
// it, says so, and erases itself. Until the device has picked the request up, the same
// dialog withdraws it. What is said about a request's state are the server's words: only
// the server knows whether the device has it already. An erase that did not go through
// can be asked for again, or dismissed.
import React, { useState } from "react";
import { useMutation, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import InputField from "components/forms/fields/InputField";
import InfoBanner from "components/InfoBanner";
import Modal from "components/Modal";
import Spinner from "components/Spinner";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";

import customEraseAPI, {
  eraseQueryKey,
  ICustomEraseOverview,
} from "./customEraseAPI";
import { formatEraseDate, useEraseStatus } from "./EraseStatus";

const baseClass = "custom-erase";

interface IEraseDeviceModalProps {
  /** The host as shown in the host header. */
  host: { id: number; display_name?: string; status?: string };
  onExit: () => void;
}

const EraseDeviceModal = ({ host, onExit }: IEraseDeviceModalProps) => {
  const queryClient = useQueryClient();
  const hostId = host.id;
  const queryKey = eraseQueryKey(hostId);
  const isOffline = host.status !== "online";
  const { data, isLoading, error } = useEraseStatus(hostId);

  const [typed, setTyped] = useState("");
  // The form is asked for again after a request that did not work.
  const [formWanted, setFormWanted] = useState(false);

  const onDone = async (resp: ICustomEraseOverview) => {
    await queryClient.cancelQueries(queryKey);
    queryClient.setQueryData(queryKey, resp);
  };
  const onFailed = (fallback: string) => (err: unknown) => {
    notify.error(getErrorReason(err) || fallback, { response: err });
    queryClient.invalidateQueries(queryKey);
  };

  const { mutate: erase, isLoading: isErasing } = useMutation(
    () => customEraseAPI.erase(hostId, typed),
    {
      onSuccess: async (resp) => {
        setTyped("");
        setFormWanted(false);
        await onDone(resp);
      },
      onError: onFailed("Couldn't request the erase. Please try again."),
    }
  );
  const { mutate: withdraw, isLoading: isWithdrawing } = useMutation(
    () => customEraseAPI.cancel(hostId),
    {
      onSuccess: async (resp) => {
        notify.success(resp.latest?.detail || "The erase was withdrawn.");
        await onDone(resp);
      },
      onError: onFailed("Couldn't withdraw the erase."),
    }
  );

  const { mutate: dismiss, isLoading: isDismissing } = useMutation(
    () => customEraseAPI.dismiss(hostId),
    {
      onSuccess: async (resp) => {
        notify.success(
          "Dismissed. The marker is gone and its notification is closed."
        );
        await onDone(resp);
        onExit();
      },
      onError: onFailed("Couldn't dismiss this. Please try again."),
    }
  );

  const name = data?.name || host.display_name || "";
  const latest = data?.latest ?? null;
  const device = <b>{name || "This device"}</b>;

  const renderPickedUp = () => (
    <div className={`${baseClass}__result`}>
      <div className={`${baseClass}__waiting`} role="status">
        <Spinner size="x-small" centered={false} delay={0} />
        <span>Waiting for {device} to answer...</span>
      </div>
      <p>{latest?.detail}</p>
      <p className={`${baseClass}__help`}>
        The device checks first that Windows can erase it, and says so here. If
        it never answers, the erase began before the agent could report.
      </p>
      <div className="modal-cta-wrap">
        <Button onClick={onExit}>Close</Button>
      </div>
    </div>
  );

  const renderPending = () => (
    <div className={`${baseClass}__result`}>
      <div className={`${baseClass}__waiting`} role="status">
        <Spinner size="x-small" centered={false} delay={0} />
        <span>Waiting for {device} to pick up the erase...</span>
      </div>
      <p className={`${baseClass}__help`}>
        {isOffline
          ? "This device is offline. It erases itself the next time it connects to Fleet, whenever that is. Until it has picked the erase up, the erase can be withdrawn."
          : "This usually takes less than a minute. The device checks first that Windows can erase it, and says so here. Once it has picked the erase up, it can no longer be withdrawn."}
      </p>
      <div className="modal-cta-wrap">
        <Button onClick={onExit} disabled={isWithdrawing}>
          Close
        </Button>
        {data?.can_erase && latest?.can_withdraw && (
          <Button
            variant="secondary"
            onClick={() => withdraw()}
            isLoading={isWithdrawing}
            disabled={isWithdrawing}
          >
            Withdraw the erase
          </Button>
        )}
      </div>
    </div>
  );

  const renderAccepted = () => {
    const stillThere = latest?.outcome === "still_there";
    return (
      <div className={`${baseClass}__result`}>
        {stillThere ? (
          <InfoBanner color="yellow">
            {device} accepted the erase on{" "}
            {formatEraseDate(latest?.accepted_at)}, and is reporting to Fleet
            again with the same agent as before. So it was not erased, or it was
            put back as it was (from a backup or a virtual machine checkpoint).
            Look at the device.
          </InfoBanner>
        ) : (
          <p>
            {device} accepted the erase on{" "}
            {formatEraseDate(latest?.accepted_at)}. It erases itself now and
            does not report again: Fleet cannot tell you when it has finished.
          </p>
        )}
        {latest?.detail && (
          <InfoBanner color="yellow">{latest.detail}</InfoBanner>
        )}
        <p className={`${baseClass}__help`}>
          {stillThere
            ? "An admin can erase it again, or dismiss this. Dismissing changes nothing on the device: it takes the marker off the device's page and closes the notification."
            : "Do not delete the device in Fleet. When it is set up again and the agent is installed, it comes back as this same record, with its name, user and group, and a new BitLocker key is stored by itself."}
        </p>
        <div className="modal-cta-wrap">
          <Button onClick={onExit} disabled={isDismissing}>
            Done
          </Button>
          {data?.can_erase && stillThere && (
            <>
              <Button
                variant="secondary"
                onClick={() => setFormWanted(true)}
                disabled={isDismissing}
              >
                Erase again
              </Button>
              <Button
                variant="secondary"
                onClick={() => dismiss()}
                isLoading={isDismissing}
                disabled={isDismissing}
              >
                Dismiss
              </Button>
            </>
          )}
        </div>
      </div>
    );
  };

  const renderForm = (overview: ICustomEraseOverview) => {
    if (!overview.supported || !overview.can_erase) {
      return (
        <>
          <p>
            {overview.supported
              ? "Only admins can erase a device."
              : "Erasing a device from Fleet is only available for Windows devices for now."}
          </p>
          <div className="modal-cta-wrap">
            <Button onClick={onExit}>Close</Button>
          </div>
        </>
      );
    }
    return (
      <form
        className={`${baseClass}__form`}
        onSubmit={(e) => {
          e.preventDefault();
          if (typed.trim() === name) erase();
        }}
      >
        {latest &&
          (latest.status === "failed" ||
            latest.status === "canceled" ||
            latest.status === "unclear") && (
            <InfoBanner color="yellow">
              {/* The device had it and did not say that nothing was started: nobody
                  knows that it did not happen. */}
              {latest.status === "unclear" ||
              (latest.picked_up_at && latest.status === "canceled")
                ? "About the last erase asked for here: "
                : "The last erase asked for here did not happen. "}
              {latest.detail}
            </InfoBanner>
          )}
        <p>
          This removes everything on {device}: all accounts, files and apps, and
          the Fleet agent with them. Windows is put back as new.{" "}
          <b>It cannot be undone.</b>
        </p>
        {overview.serial && (
          <p className={`${baseClass}__serial`}>
            Serial number: <b>{overview.serial}</b>
          </p>
        )}
        <ul className={`${baseClass}__points`}>
          <li>
            The device first checks that Windows can erase it. If not (the
            Windows Recovery Environment cannot be switched on, another built-in
            drive is locked or unreadable, or the Windows drive has less than 10
            GB free), nothing is changed and you see the reason here.
          </li>
          <li>
            It then tells Fleet that it accepted, and starts a minute later.
            After that it does not report again: Fleet cannot tell you when the
            erase has finished.
          </li>
          <li>
            If the device is switched off half-way, or Windows cannot finish, it
            may start again as it was, or Windows may have to be installed again
            from a USB stick.
          </li>
          {isOffline && (
            <li>
              This device is offline. It erases itself the next time it connects
              to Fleet, whenever that is. Until then you can withdraw the erase.
            </li>
          )}
        </ul>
        <InputField
          name="custom-erase-confirm"
          label={
            <>
              Type <b>{name}</b> to confirm
            </>
          }
          value={typed}
          onChange={(value: string) => setTyped(value)}
          disabled={isErasing}
          blockAutoComplete
        />
        <div className="modal-cta-wrap">
          <Button
            type="submit"
            variant="alert"
            isLoading={isErasing}
            disabled={isErasing || !name || typed.trim() !== name}
          >
            Erase device
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isErasing}>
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
              "Couldn't load this device's erase state. Close this window and try again."}
          </InfoBanner>
          <div className="modal-cta-wrap">
            <Button onClick={onExit}>Close</Button>
          </div>
        </>
      );
    }
    if (latest?.status === "pending") {
      return latest.picked_up_at ? renderPickedUp() : renderPending();
    }
    if (
      latest?.status === "accepted" &&
      latest.outcome !== "returned" &&
      latest.outcome !== "dismissed" &&
      !formWanted
    ) {
      return renderAccepted();
    }
    return renderForm(data);
  };

  return (
    <Modal title="Erase device" onExit={onExit} className={baseClass}>
      {renderBody()}
    </Modal>
  );
};

export default EraseDeviceModal;
