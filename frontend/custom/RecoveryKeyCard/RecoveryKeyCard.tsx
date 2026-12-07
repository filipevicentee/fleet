// CUSTOM: recoverykeys. Host-page card for the BitLocker recovery key Fleet holds.
// A key is fetched only when "Show key" or "Copy key" is clicked (each fetch is recorded
// on the server), so what is blurred on screen is a placeholder, never the real key.
// From here the built-in BitLocker script can also be started: to store a key when Fleet
// holds none, and to replace the key after it was used.
// Reuses the upstream `user-card` classes for layout.
import classnames from "classnames";
import { EraseKeyNote } from "custom/EraseDevice";
import { isLockLive, LockKeyNote, useLockStatus } from "custom/LockDevice";
import { RECOVERY_KEY_ARCHIVE_PATH } from "custom/Notifications/paths";
import Quiet from "custom/Quiet";
import React, { useContext, useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "react-query";
import { Link } from "react-router";

import Button from "components/buttons/Button";
import Card from "components/Card";
import CardHeader from "components/CardHeader";
import DataSet from "components/DataSet";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";
import { stringToClipboard } from "utilities/copy_text";
import { internationalTimeFormat } from "utilities/helpers";

import customRecoveryKeyAPI, {
  ICustomRecoveryKeyInfo,
  ICustomRecoveryKeyStatus,
  ICustomRevealedKey,
} from "./customRecoveryKeyAPI";

const baseClass = "user-card";
const ownClass = "custom-recovery-key";
// Same shape as a BitLocker recovery password, so the blurred text has the right width.
const PLACEHOLDER = "000000-000000-000000-000000-000000-000000-000000-000000";
/** A shown key is hidden again after this long. */
export const AUTO_HIDE_MS = 60 * 1000;
/** While a script is on its way to the device, the card looks again this often. */
export const BUSY_REFRESH_MS = 10 * 1000;

export const formatDate = (value?: string): string => {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime())
    ? internationalTimeFormat(date)
    : "---";
};

/** One key: blurred placeholder or the real thing, with its ID and when Fleet got it. */
export const RecoveryKeyValue = ({
  info,
  password,
}: {
  info: ICustomRecoveryKeyInfo;
  password?: string;
}) => (
  <>
    <DataSet
      title="Recovery key"
      value={
        password ? (
          <span
            data-testid="recovery-key-value"
            className={`${ownClass}__value`}
            style={{ userSelect: "all" }}
          >
            {password}
          </span>
        ) : (
          <>
            {/* The digits are a stand-in to blur, not the key: not for screen readers. */}
            <span
              data-testid="recovery-key-value"
              aria-hidden="true"
              className={`${ownClass}__value`}
              style={{ filter: "blur(5px)", userSelect: "none" }}
            >
              {PLACEHOLDER}
            </span>
            <span className="sr-only">Hidden</span>
          </>
        )
      }
    />
    <DataSet title="Key ID" value={info.recovery_key_id || "---"} textOnly />
    <DataSet
      title="Stored in Fleet"
      value={`${formatDate(info.stored_at)}${
        info.confirmed ? "" : " · waiting for the device to confirm"
      }`}
      textOnly
    />
  </>
);

interface IRecoveryKeyCardProps {
  /** The host as loaded by the host details page. */
  host: { id: number; platform: string };
  className?: string;
}

const RecoveryKeyCardInner = ({ host, className }: IRecoveryKeyCardProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const queryClient = useQueryClient();
  const [shown, setShown] = useState<ICustomRevealedKey[] | null>(null);
  const [isFetchingKey, setIsFetchingKey] = useState(false);
  const [isStarting, setIsStarting] = useState(false);
  const [isConfirmingReplace, setIsConfirmingReplace] = useState(false);

  const isWindows = host?.platform === "windows";
  const hostId = host?.id;
  const queryKey = ["custom-recovery-key", hostId];

  const { data: status, isLoading, isError } = useQuery<
    ICustomRecoveryKeyStatus,
    Error
  >(queryKey, () => customRecoveryKeyAPI.getStatus(hostId), {
    enabled: isWindows && !!hostId,
    refetchOnWindowFocus: false,
    refetchInterval: (data) => (data?.busy ? BUSY_REFRESH_MS : false),
  });
  // CUSTOM: lock. The server refuses to replace the key of a device that is being locked.
  const lockIsLive = isLockLive(useLockStatus(hostId, isWindows).data?.latest);

  // Never leave a key on screen, or in memory: drop it after a while, when the host
  // changes, and when the keys Fleet holds are no longer the ones that were fetched.
  useEffect(() => {
    if (!shown) return undefined;
    const timer = setTimeout(() => setShown(null), AUTO_HIDE_MS);
    return () => clearTimeout(timer);
  }, [shown]);
  const keyIds = (status?.keys ?? []).map((k) => k.recovery_key_id).join();
  useEffect(() => setShown(null), [hostId, keyIds]);
  // The host this card is showing now, for answers that arrive after it changed.
  const currentHost = useRef(hostId);
  currentHost.current = hostId;

  if (!isWindows || !hostId) return null;

  const fetchKeys = async (): Promise<ICustomRevealedKey[] | null> => {
    if (shown) return shown;
    setIsFetchingKey(true);
    try {
      const resp = await customRecoveryKeyAPI.reveal(hostId);
      // The server recorded this view; refresh "Last viewed" and the Notifications page.
      queryClient.invalidateQueries(queryKey);
      queryClient.invalidateQueries(["custom-notifications"]);
      // An answer for a host the card has moved away from is dropped.
      if (currentHost.current !== hostId) return null;
      return resp.keys?.length ? resp.keys : null;
    } catch (err) {
      notify.error(
        getErrorReason(err) ||
          "Couldn't get the recovery key. Please try again.",
        { response: err }
      );
      return null;
    } finally {
      setIsFetchingKey(false);
    }
  };

  const onToggleShow = async () => {
    if (shown) {
      setShown(null);
      return;
    }
    const keys = await fetchKeys();
    if (keys) setShown(keys);
  };

  const onCopy = async () => {
    const keys = await fetchKeys();
    if (!keys) return;
    try {
      await stringToClipboard(keys[0].recovery_password);
      notify.success("Recovery key copied.");
    } catch {
      notify.error("Couldn't copy the key. Show it and copy it by hand.");
    }
  };

  const startScript = async (replace: boolean) => {
    setIsStarting(true);
    try {
      await customRecoveryKeyAPI.run(hostId, replace);
      notify.success(
        replace
          ? "The device makes a new key at its next check-in. The current key works until Fleet has the new one."
          : "The BitLocker script is on its way to the device."
      );
      setShown(null);
      queryClient.invalidateQueries(queryKey);
      queryClient.invalidateQueries(["custom-script-runs"]);
    } catch (err) {
      notify.error(
        getErrorReason(err) || "Couldn't start the BitLocker script.",
        { response: err }
      );
    } finally {
      setIsStarting(false);
      setIsConfirmingReplace(false);
    }
  };

  const canAct = !!(isGlobalAdmin || isGlobalMaintainer);
  const keys = status?.keys ?? [];
  const canReveal = canAct && keys.length > 0 && !!status?.configured;
  const passwordOf = (id: string) =>
    shown?.find((k) => k.recovery_key_id === id)?.recovery_password;

  const renderBody = () => {
    if (isLoading) return <p>Loading...</p>;
    if (isError || !status) {
      return <p>Couldn&apos;t load the recovery key status.</p>;
    }
    if (keys.length === 0) {
      return (
        <>
          <p>Fleet holds no recovery key for this device.</p>
          {!status.configured && (
            <p>
              This Fleet server has no escrow key, so it cannot store recovery
              keys.
            </p>
          )}
          {status.busy && (
            <p>
              The BitLocker script is on its way to this device. The key appears
              here once the device has run it.
            </p>
          )}
          {canAct && status.configured && !status.busy && (
            <div>
              <Button
                variant="secondary"
                onClick={() => startScript(false)}
                isLoading={isStarting}
                disabled={isStarting}
              >
                Turn on BitLocker and store the key
              </Button>
            </div>
          )}
          <p className={`${ownClass}__note`}>
            A device that was deleted from Fleet and added again counts as a new
            device: the key stored for it before is not carried over.
          </p>
        </>
      );
    }
    let replaceNote = "Do this after the key was used or given to someone.";
    if (lockIsLive) {
      replaceNote =
        "Not while this device is being locked from Fleet, or is locked: its key is replaced by itself once it has been unlocked.";
    } else if (status.busy) {
      replaceNote = "A BitLocker script is on its way to this device.";
    }
    return (
      <>
        {keys.map((k) => (
          <RecoveryKeyValue
            key={k.recovery_key_id}
            info={k}
            password={passwordOf(k.recovery_key_id)}
          />
        ))}
        {/* CUSTOM: lock. While the device is locked from Fleet, this key is what opens it. */}
        <LockKeyNote hostId={hostId} className={`${ownClass}__note`} />
        {/* CUSTOM: erase. An erase after this key was stored may have made it useless. */}
        <EraseKeyNote
          hostId={hostId}
          newestKeyStoredAt={keys
            .map((k) => k.stored_at)
            .sort()
            .pop()}
          className={`${ownClass}__note`}
        />
        {keys.length > 1 && (
          <p className={`${ownClass}__note`}>
            The key is being replaced. Until the device confirms the new key,
            both open the disk; the BitLocker recovery screen shows the ID of
            the key it asks for.
          </p>
        )}
        <DataSet
          title="Last viewed"
          value={
            status.last_viewed_at
              ? `${formatDate(status.last_viewed_at)} by ${
                  status.last_viewed_by || "unknown"
                }`
              : "Never"
          }
          textOnly
        />
        {!status.configured && (
          <p>
            This Fleet server has no escrow key, so the key can&apos;t be shown
            here. Use the fleet-bitlocker-recovery tool.
          </p>
        )}
        {canReveal && (
          <div className={`${ownClass}__replace`}>
            <Button
              variant="secondary"
              size="small"
              onClick={() => setIsConfirmingReplace(true)}
              disabled={status.busy || isStarting || lockIsLive}
            >
              Replace key
            </Button>
            <span className={`${ownClass}__note`}>{replaceNote}</span>
          </div>
        )}
      </>
    );
  };

  return (
    <Card className={classnames(baseClass, className)} paddingSize="xlarge">
      <div className={`${baseClass}__header`}>
        <CardHeader header="BitLocker recovery key" />
        {canReveal && (
          <div className={`${baseClass}__header-actions`}>
            <Button
              variant="secondary"
              size="small"
              icon={shown ? "eye-slash" : "eye"}
              onClick={onToggleShow}
              disabled={isFetchingKey}
            >
              {shown ? "Hide key" : "Show key"}
            </Button>
            {keys.length === 1 && (
              <Button
                variant="secondary"
                size="small"
                icon="copy"
                onClick={onCopy}
                disabled={isFetchingKey}
              >
                Copy key
              </Button>
            )}
          </div>
        )}
      </div>
      {renderBody()}
      {isGlobalAdmin && (
        <p className={`${ownClass}__note`}>
          <Link to={RECOVERY_KEY_ARCHIVE_PATH}>Recovery key archive</Link>: keys
          of devices that were deleted from Fleet.
        </p>
      )}
      {isConfirmingReplace && (
        <Modal
          title="Replace recovery key"
          onExit={() => setIsConfirmingReplace(false)}
        >
          <>
            <p>
              The device makes a new recovery key and sends it to Fleet. The
              current key keeps working until Fleet has the new one; after that
              only the new key opens the disk.
            </p>
            <div className="modal-cta-wrap">
              <Button
                onClick={() => startScript(true)}
                isLoading={isStarting}
                disabled={isStarting}
              >
                Replace key
              </Button>
              <Button
                variant="secondary"
                onClick={() => setIsConfirmingReplace(false)}
                disabled={isStarting}
              >
                Cancel
              </Button>
            </div>
          </>
        </Modal>
      )}
    </Card>
  );
};

/** Renders nothing for hosts that aren't Windows, and nothing if it breaks. */
const RecoveryKeyCard = (props: IRecoveryKeyCardProps) => (
  <Quiet>
    <RecoveryKeyCardInner {...props} />
  </Quiet>
);

export default RecoveryKeyCard;
