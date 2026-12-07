// CUSTOM: lock. What the rest of a host's page shows about a lock: the marker next to the
// host's name, and the note under the BitLocker key that opens a locked device.
import React from "react";
import { useQuery } from "react-query";

import { internationalTimeFormat } from "utilities/helpers";

import customLockAPI, {
  ICustomLock,
  ICustomLockOverview,
  lockQueryKey,
} from "./customLockAPI";

/** While the device has not answered, look again this often. */
export const LOCK_PENDING_REFRESH_MS = 5 * 1000;
/** While it is locked: it reports again once someone has typed its key. */
export const LOCK_LOCKED_REFRESH_MS = 60 * 1000;
/** A lock that has waited this long waits for a device that is off: look less often. */
export const LOCK_WAITING_LONG_MS = 10 * 60 * 1000;

export const formatLockDate = (value?: string) => {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime())
    ? internationalTimeFormat(date)
    : "---";
};

/** Whether the device is locked by this request, or may be. */
export const isLocked = (latest?: ICustomLock | null) =>
  !!latest &&
  (latest.status === "locked" || latest.status === "unclear") &&
  !latest.unlocked_at;

/** Whether a lock is on its way to the device or on it: Fleet leaves its key alone then. */
export const isLockLive = (latest?: ICustomLock | null) =>
  latest?.status === "pending" || isLocked(latest);

/** How often to look again, if at all: often only while an answer is about to come. */
export const lockRefreshInterval = (
  latest?: ICustomLock | null,
  now = Date.now()
): number | false => {
  if (latest?.status === "pending") {
    const since = Date.parse(latest.picked_up_at ?? latest.requested_at);
    return now - since > LOCK_WAITING_LONG_MS
      ? LOCK_LOCKED_REFRESH_MS
      : LOCK_PENDING_REFRESH_MS;
  }
  return isLocked(latest) ? LOCK_LOCKED_REFRESH_MS : false;
};

/** A device's lock state. Only asked for Windows hosts (nothing else can be locked yet). */
export const useLockStatus = (hostId?: number, enabled = true) =>
  useQuery<ICustomLockOverview, Error>(
    lockQueryKey(hostId ?? 0),
    () => customLockAPI.status(hostId ?? 0),
    {
      enabled: enabled && !!hostId,
      retry: false,
      refetchOnWindowFocus: false,
      refetchInterval: (d) => lockRefreshInterval(d?.latest),
    }
  );

/** What the marker next to the host's name says, if anything. */
export const lockTag = (
  latest?: ICustomLock | null
): { text: string; tip: string; kind: "error" | "warning" } | null => {
  if (!latest) return null;
  if (latest.status === "pending" && latest.picked_up_at) {
    return {
      text: "Lock picked up",
      tip:
        "This device has picked the lock up and has not answered yet. It can no longer be withdrawn. Click to see it.",
      kind: "warning",
    };
  }
  if (latest.status === "pending") {
    return {
      text: "Lock pending",
      tip:
        "This device locks itself the next time it connects to Fleet. Click to see it, or to withdraw it.",
      kind: "warning",
    };
  }
  if (!isLocked(latest)) return null;
  if (latest.status === "unclear") {
    return {
      text: "Lock not confirmed",
      tip:
        "This device had a lock and did not say what became of it. It may ask for its recovery key at its next start. Click to see it.",
      kind: "warning",
    };
  }
  if (latest.not_restarted) {
    return {
      text: "Locked, not restarted",
      tip:
        "This device was locked, but has not restarted since: it asks for its recovery key from its next restart on. Click to see it.",
      kind: "warning",
    };
  }
  return {
    text: "Locked",
    tip: `This device was locked on ${formatLockDate(
      latest.locked_at
    )}. It asks for its BitLocker recovery key at every start. Click to see how to unlock it.`,
    kind: "error",
  };
};

interface ILockStatusTagProps {
  hostId: number;
  onClick: () => void;
}

/** Next to the host's name: Fleet's own device status tag, opening the lock dialog. */
export const LockStatusTag = ({ hostId, onClick }: ILockStatusTagProps) => {
  const { data } = useLockStatus(hostId);
  const tag = lockTag(data?.latest);
  if (!tag) return null;
  return (
    <button
      type="button"
      className="custom-lock__tag-button"
      onClick={onClick}
      title={tag.tip}
    >
      <span className={`host-header__device-status-tag ${tag.kind}`}>
        {tag.text}
      </span>
    </button>
  );
};

interface ILockKeyNoteProps {
  hostId: number;
  className?: string;
}

/**
 * Under a BitLocker recovery key: says so while the device is locked from Fleet, because
 * this key is then what gets it running again.
 */
export const LockKeyNote = ({ hostId, className }: ILockKeyNoteProps) => {
  const { data } = useLockStatus(hostId);
  const latest = data?.latest;
  if (!isLocked(latest)) return null;
  let text =
    "This device may be locked from Fleet. If it asks for a recovery key, this is the one.";
  if (latest?.status === "locked") {
    text = latest.not_restarted
      ? "This device was locked from Fleet and has not restarted yet. From its next restart on it asks for this key at the BitLocker recovery screen."
      : "This device is locked from Fleet. This key opens it: type it at the BitLocker recovery screen of the device. Once the device reports to Fleet again, the key is replaced by itself.";
  }
  return <p className={className}>{text}</p>;
};
