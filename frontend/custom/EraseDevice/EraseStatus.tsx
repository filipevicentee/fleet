// CUSTOM: erase. What the rest of a host's page shows about an erase: the marker next to
// the host's name, and the note under a BitLocker key that the erase may have made useless.
import React from "react";
import { useQuery } from "react-query";

import { internationalTimeFormat } from "utilities/helpers";

import customEraseAPI, {
  eraseQueryKey,
  ICustomErase,
  ICustomEraseOverview,
} from "./customEraseAPI";

/** While the device has not answered, look again this often. */
export const ERASE_PENDING_REFRESH_MS = 5 * 1000;

export const formatEraseDate = (value?: string) => {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime())
    ? internationalTimeFormat(date)
    : "---";
};

/** A device's erase state. Only asked for Windows hosts (nothing else can be erased yet). */
export const useEraseStatus = (hostId?: number, enabled = true) =>
  useQuery<ICustomEraseOverview, Error>(
    eraseQueryKey(hostId ?? 0),
    () => customEraseAPI.status(hostId ?? 0),
    {
      enabled: enabled && !!hostId,
      retry: false,
      refetchOnWindowFocus: false,
      refetchInterval: (d) =>
        d?.latest?.status === "pending" ? ERASE_PENDING_REFRESH_MS : false,
    }
  );

/** What the marker next to the host's name says, if anything. */
export const eraseTag = (
  latest?: ICustomErase | null
): { text: string; tip: string; kind: "error" | "warning" } | null => {
  if (!latest) return null;
  if (latest.status === "pending" && latest.picked_up_at) {
    return {
      text: "Erase picked up",
      tip:
        "This device has picked the erase up and has not answered yet. It can no longer be withdrawn. Click to see it.",
      kind: "error",
    };
  }
  if (latest.status === "pending") {
    return {
      text: "Erase pending",
      tip:
        "This device erases itself the next time it connects to Fleet. Click to see it, or to withdraw it.",
      kind: "error",
    };
  }
  if (latest.status === "unclear") {
    return {
      text: "Erase not confirmed",
      tip:
        "This device had an erase and did not say what became of it. It may be erasing itself. Click to see it.",
      kind: "warning",
    };
  }
  if (
    latest.status !== "accepted" ||
    latest.outcome === "returned" ||
    latest.outcome === "dismissed"
  ) {
    return null;
  }
  if (latest.outcome === "still_there") {
    return {
      text: "Erase did not go through",
      tip:
        "This device accepted an erase and is reporting to Fleet again with the same agent as before: it was not erased, or it was put back as it was. Click to see it.",
      kind: "warning",
    };
  }
  return {
    text: "Erase accepted",
    tip: `This device accepted an erase on ${formatEraseDate(
      latest.accepted_at
    )}. It erases itself and does not report again until it is set up anew.`,
    kind: "error",
  };
};

interface IEraseStatusTagProps {
  hostId: number;
  onClick: () => void;
}

/** Next to the host's name: Fleet's own device status tag, opening the erase dialog. */
export const EraseStatusTag = ({ hostId, onClick }: IEraseStatusTagProps) => {
  const { data } = useEraseStatus(hostId);
  const tag = eraseTag(data?.latest);
  if (!tag) return null;
  return (
    <button
      type="button"
      className="custom-erase__tag-button"
      onClick={onClick}
      title={tag.tip}
    >
      <span className={`host-header__device-status-tag ${tag.kind}`}>
        {tag.text}
      </span>
    </button>
  );
};

interface IEraseKeyNoteProps {
  hostId: number;
  /** When Fleet stored the newest key it shows for this device. */
  newestKeyStoredAt?: string;
  className?: string;
}

/**
 * Under a BitLocker recovery key: says so when the device accepted an erase after Fleet
 * got that key. The key is kept all the same: nothing reports that an erase finished, and
 * if it did not, the key still fits.
 */
export const EraseKeyNote = ({
  hostId,
  newestKeyStoredAt,
  className,
}: IEraseKeyNoteProps) => {
  const { data } = useEraseStatus(hostId);
  const latest = data?.latest;
  if (
    !latest ||
    latest.status !== "accepted" ||
    !latest.accepted_at ||
    latest.outcome === "dismissed"
  ) {
    return null;
  }
  if (
    newestKeyStoredAt &&
    new Date(newestKeyStoredAt).getTime() >=
      new Date(latest.accepted_at).getTime()
  ) {
    return null; // this key is from after the erase
  }
  return (
    <p className={className}>
      {latest.outcome === "still_there"
        ? `This device accepted an erase on ${formatEraseDate(
            latest.accepted_at
          )} and is reporting again as before, so this key should still fit.`
        : `This device accepted an erase on ${formatEraseDate(
            latest.accepted_at
          )}. If the erase went through, this key no longer opens it. A new key is stored by itself once the device is set up again.`}
    </p>
  );
};
