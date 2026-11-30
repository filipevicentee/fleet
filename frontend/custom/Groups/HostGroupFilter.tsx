// CUSTOM: groups. The group filter of the hosts page, next to Fleet's status and label
// filters. It works through the host search the server already understands
// ("group:<name>", or "group:" for devices in no group), so the list, its count, the
// export and the bulk actions all follow it without further changes to Fleet's page.
// The price: the search box holds the group filter, so it cannot be combined with a text
// search. Status and label filters do combine with it.
import React, { useEffect, useRef, useState } from "react";
import { InjectedRouter } from "react-router";

import DropdownWrapper from "components/forms/fields/DropdownWrapper";

import { groupOfSearch, groupSearch, NO_GROUP_SEARCH } from "./customGroupsAPI";
import { Quiet, useGroups } from "./GroupCells";

const ALL_GROUPS = "all";
const NO_GROUP = "none";

/**
 * Fleet's hosts page reads the search text from the address bar only when it opens. This
 * keeps the two in step when something other than the page's own search box changes the
 * address: our group filter, or a link to a group's devices followed from the list itself.
 *
 * Returns a key for the page's table. The table's search box cannot be given new text
 * from outside, so the table is rebuilt when the key changes.
 */
export const useHostSearchFromUrl = (
  urlSearch: string | undefined,
  search: string,
  setSearch: (search: string) => void
): number => {
  const [tableKey, setTableKey] = useState(0);
  const lastUrlSearch = useRef(urlSearch ?? "");

  useEffect(() => {
    const next = urlSearch ?? "";
    if (next === lastUrlSearch.current) return;
    lastUrlSearch.current = next;
    // When the search box caused the change, the page already holds the new text.
    if (next !== search) {
      setSearch(next);
      setTableKey((key) => key + 1);
    }
  }, [urlSearch, search, setSearch]);

  return tableKey;
};

interface IHostGroupFilterProps {
  /** The hosts page's current search text. */
  search: string;
  /** react-router v3 location: pathname and query of the hosts page. */
  location: { pathname: string; query: Record<string, unknown> };
  router: InjectedRouter;
  isDisabled?: boolean;
}

const HostGroupFilterInner = ({
  search,
  location,
  router,
  isDisabled,
}: IHostGroupFilterProps) => {
  const { data: groups } = useGroups();
  // Nothing to filter by until there is a group.
  if (!groups || groups.length === 0) return null;

  const filteredBy = groupOfSearch(search);
  let value = ALL_GROUPS;
  if (filteredBy === "") value = NO_GROUP;
  else if (filteredBy !== undefined) {
    const group = groups.find(
      (g) => g.name.toLowerCase() === filteredBy.toLowerCase()
    );
    if (group) value = String(group.id);
  }

  const onChange = (selected: string) => {
    let nextSearch: string | undefined;
    if (selected === NO_GROUP) nextSearch = NO_GROUP_SEARCH;
    else if (selected !== ALL_GROUPS) {
      const group = groups.find((g) => String(g.id) === selected);
      nextSearch = group && groupSearch(group.name);
    }
    router.replace({
      pathname: location.pathname,
      query: { ...location.query, query: nextSearch, page: 0 },
    });
  };

  return (
    <DropdownWrapper
      ariaLabel="Filter by group"
      name="custom-group-filter"
      className="custom-groups__host-filter"
      value={value}
      options={[
        { label: "All groups", value: ALL_GROUPS },
        ...groups.map((g) => ({ label: g.name, value: String(g.id) })),
        { label: "No group", value: NO_GROUP },
      ]}
      onChange={(option) => onChange(option?.value ?? ALL_GROUPS)}
      variant="table-filter"
      isDisabled={isDisabled}
    />
  );
};

const HostGroupFilter = (props: IHostGroupFilterProps) => (
  <Quiet>
    <HostGroupFilterInner {...props} />
  </Quiet>
);

export default HostGroupFilter;
