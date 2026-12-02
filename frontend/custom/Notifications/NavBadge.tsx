// CUSTOM: notifications. The "Notifications" entry of the top menu, with the number of
// open notifications next to it. Hooked into SiteTopNav.tsx, which shows every other
// entry's name unchanged.

import Quiet from "custom/Quiet";
import React from "react";
import { useQuery } from "react-query";

import customNotificationsAPI from "./customNotificationsAPI";

export const NOTIFICATIONS_NAV_NAME = "Notifications";
export const OPEN_COUNT_QUERY_KEY = ["custom-notifications-count"];
const REFRESH_MS = 60 * 1000;

const OpenCount = () => {
  const { data } = useQuery<{ open: number }, Error>(
    OPEN_COUNT_QUERY_KEY,
    () => customNotificationsAPI.count(),
    { refetchInterval: REFRESH_MS, staleTime: REFRESH_MS / 2, retry: false }
  );
  const open = data?.open ?? 0;
  if (open <= 0) return null;
  return (
    <span className="custom-notifications__nav-count">
      <span aria-hidden="true">{open > 99 ? "99+" : open}</span>
      <span className="sr-only">{`${open} open`}</span>
    </span>
  );
};

/** What the top menu shows for an entry: its name, and for ours the open count. */
export const customNavName = (name: string): React.ReactNode =>
  name === NOTIFICATIONS_NAV_NAME ? (
    <span className="custom-notifications__nav-name">
      <span className="custom-notifications__nav-text" data-text={name}>
        {name}
      </span>
      <Quiet>
        <OpenCount />
      </Quiet>
    </span>
  ) : (
    name
  );
