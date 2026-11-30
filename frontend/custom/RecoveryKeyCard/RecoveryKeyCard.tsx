// CUSTOM: recoverykeys. Host-page card showing the escrowed BitLocker recovery key.
// The key is fetched only when "Show key" or "Copy key" is clicked (each fetch is recorded
// on the server), so what is blurred on screen is a placeholder, never the real key.
// Reuses the upstream `user-card` classes for layout.
import classnames from "classnames";
import React, { useContext, useEffect, useState } from "react";
import { useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import Card from "components/Card";
import CardHeader from "components/CardHeader";
import DataSet from "components/DataSet";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";
import { stringToClipboard } from "utilities/copy_text";
import { internationalTimeFormat } from "utilities/helpers";

import customRecoveryKeyAPI, {
  ICustomRecoveryKeyStatus,
} from "./customRecoveryKeyAPI";

const baseClass = "user-card";
const ESCROW_SCRIPT = "bitlocker-escrow.ps1";
// Same shape as a BitLocker recovery password, so the blurred text has the right width.
const PLACEHOLDER = "000000-000000-000000-000000-000000-000000-000000-000000";
/** A shown key is hidden again after this long. */
export const AUTO_HIDE_MS = 60 * 1000;

const formatDate = (value?: string): string => {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime())
    ? internationalTimeFormat(date)
    : "---";
};

interface IRecoveryKeyCardProps {
  /** The host as loaded by the host details page. */
  host: { id: number; platform: string };
  className?: string;
}

/** Renders nothing for hosts that aren't Windows. */
const RecoveryKeyCard = ({ host, className }: IRecoveryKeyCardProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const queryClient = useQueryClient();
  const [shownKey, setShownKey] = useState<string | null>(null);
  const [isFetchingKey, setIsFetchingKey] = useState(false);

  const isWindows = host?.platform === "windows";
  const hostId = host?.id;

  const { data: status, isLoading, isError } = useQuery<
    ICustomRecoveryKeyStatus,
    Error
  >(
    ["custom-recovery-key", hostId],
    () => customRecoveryKeyAPI.getStatus(hostId),
    { enabled: isWindows && !!hostId, refetchOnWindowFocus: false }
  );

  // Never leave a key on screen: hide it after a while, and when the host changes.
  useEffect(() => {
    if (!shownKey) return undefined;
    const timer = setTimeout(() => setShownKey(null), AUTO_HIDE_MS);
    return () => clearTimeout(timer);
  }, [shownKey]);
  useEffect(() => setShownKey(null), [hostId]);

  if (!isWindows || !hostId) return null;

  const fetchKey = async (): Promise<string | null> => {
    if (shownKey) return shownKey;
    setIsFetchingKey(true);
    try {
      const resp = await customRecoveryKeyAPI.reveal(hostId);
      // The server recorded this view; refresh "Last viewed".
      queryClient.invalidateQueries(["custom-recovery-key", hostId]);
      return resp.recovery_password;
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
    if (shownKey) {
      setShownKey(null);
      return;
    }
    const key = await fetchKey();
    if (key) setShownKey(key);
  };

  const onCopy = async () => {
    const key = await fetchKey();
    if (!key) return;
    try {
      await stringToClipboard(key);
      notify.success("Recovery key copied.");
    } catch {
      notify.error("Couldn't copy the key. Show it and copy it by hand.");
    }
  };

  const canReveal =
    (isGlobalAdmin || isGlobalMaintainer) &&
    !!status?.available &&
    status.configured;

  const renderBody = () => {
    if (isLoading) return <p>Loading...</p>;
    if (isError || !status) {
      return <p>Couldn&apos;t load the recovery key status.</p>;
    }
    if (!status.available) {
      return (
        <>
          <p>
            No recovery key has been escrowed for this host. Run {ESCROW_SCRIPT}{" "}
            on it.
          </p>
          <p>
            A device that was deleted from Fleet and added again counts as a new
            device: the key stored for it before is not carried over, so the
            script has to run again.
          </p>
        </>
      );
    }
    return (
      <>
        <DataSet
          title="Recovery key"
          value={
            <span
              data-testid="recovery-key-value"
              aria-label={shownKey ? "Recovery key" : "Recovery key (hidden)"}
              style={{
                fontFamily: "SourceCodePro, Menlo, Consolas, monospace",
                filter: shownKey ? undefined : "blur(5px)",
                userSelect: shownKey ? "all" : "none",
              }}
            >
              {shownKey ?? PLACEHOLDER}
            </span>
          }
        />
        <DataSet
          title="Key ID"
          value={status.recovery_key_id || "---"}
          textOnly
        />
        <DataSet
          title="Escrowed"
          value={formatDate(status.escrowed_at)}
          textOnly
        />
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
          <p>
            After this key has been used, run {ESCROW_SCRIPT} on the host again
            to replace it.
          </p>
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
              icon={shownKey ? "eye-slash" : "eye"}
              onClick={onToggleShow}
              disabled={isFetchingKey}
            >
              {shownKey ? "Hide key" : "Show key"}
            </Button>
            <Button
              variant="secondary"
              size="small"
              icon="copy"
              onClick={onCopy}
              disabled={isFetchingKey}
            >
              Copy key
            </Button>
          </div>
        )}
      </div>
      {renderBody()}
    </Card>
  );
};

export default RecoveryKeyCard;
