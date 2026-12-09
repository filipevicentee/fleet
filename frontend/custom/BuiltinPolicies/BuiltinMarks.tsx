// CUSTOM: builtinpolicies. What Fleet's own policy screens show for a built-in policy:
// the "Built-in" tag, no row checkbox, no "Edit policy" button, and the button that
// leads to the Built-in policies page. They all read one shared, cached answer.
import Quiet from "custom/Quiet";
import React, { useSyncExternalStore } from "react";
import { browserHistory } from "react-router";

import Button from "components/buttons/Button";
import { getConditionalSelectHeaderCheckboxProps } from "components/TableContainer/utilities/config_utils";
import Tag from "components/Tag";

import customBuiltinPoliciesAPI, {
  ICustomBuiltinPolicies,
} from "./customBuiltinPoliciesAPI";
import { BUILTIN_POLICIES_PATH } from "./paths";

const STALE_MS = 30 * 1000;

export const BUILTIN_TOOLTIP =
  "Comes with this server and can't be edited or deleted. Turn it on or off under Policies > Built-in policies.";

// Which of Fleet's policies are built-in ones, kept here rather than in the page's query
// cache: a row's checkbox in Fleet's Policies table asks, and Fleet's own tests render
// that table without a query cache.
let builtinIds: number[] = [];
let fetchedAt = 0;
let isFetching = false;
// Counts the answers taken in: a slower, older answer must not replace a newer one.
let published = 0;
const listeners = new Set<() => void>();

/** Takes in an answer of our endpoint: the page calls it with what it loads and saves. */
export const publishBuiltinPolicies = (answer: ICustomBuiltinPolicies) => {
  builtinIds = answer.policy_ids ?? [];
  fetchedAt = Date.now();
  published += 1;
  listeners.forEach((listener) => listener());
};

const refresh = () => {
  if (isFetching || Date.now() - fetchedAt < STALE_MS) return;
  isFetching = true;
  const before = published;
  customBuiltinPoliciesAPI
    .overview()
    .then((answer) => {
      // The page may have saved a switch in the meantime; what it published is newer.
      if (published === before) publishBuiltinPolicies(answer);
    })
    .catch(() => {
      // Not known: every policy stays as Fleet shows it. The server refuses a change
      // to a built-in policy anyway.
      fetchedAt = Date.now();
    })
    .finally(() => {
      isFetching = false;
    });
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  refresh();
  return () => {
    listeners.delete(listener);
  };
};

/** For tests: forget what was learned. */
export const forgetBuiltinPolicies = () => {
  builtinIds = [];
  fetchedAt = 0;
  isFetching = false;
  published += 1;
};

const currentIds = () => builtinIds;

/** Whether this policy of Fleet's is a built-in one (false until that is known). */
export const useIsBuiltinPolicy = (policyId?: number | null) =>
  useSyncExternalStore(
    subscribe,
    () => !!policyId && builtinIds.includes(policyId)
  );

type SelectAllProps = Parameters<
  typeof getConditionalSelectHeaderCheckboxProps
>[0]["headerProps"];

/**
 * For the "select all" checkbox of Fleet's Policies table: built-in policies have no
 * checkbox of their own, so "all" leaves them out, and with nothing else on the page
 * there is nothing to select. Without built-in policies on the page it is Fleet's own.
 */
export const useAllButBuiltin = <T,>(
  headerProps: SelectAllProps,
  fleetsOwn: T
) => {
  const ids = useSyncExternalStore(subscribe, currentIds);
  const isBuiltin = (row: { original: { id: number } }) =>
    ids.includes(row.original.id);
  if (!headerProps.rows.some(isBuiltin)) return fleetsOwn;
  const props = getConditionalSelectHeaderCheckboxProps({
    headerProps,
    checkIfRowIsSelectable: (row) => !isBuiltin(row),
  });
  return headerProps.rows.every(isBuiltin)
    ? { ...props, disabled: true }
    : props;
};

const TagInner = ({ policyId }: { policyId?: number | null }) =>
  useIsBuiltinPolicy(policyId) ? (
    <Tag tooltip={BUILTIN_TOOLTIP} size="small">
      Built-in
    </Tag>
  ) : null;

/** Next to a policy's name: "Built-in", for the policies that are. */
export const BuiltinPolicyTag = (props: { policyId?: number | null }) => (
  <Quiet>
    <TagInner {...props} />
  </Quiet>
);

/** On a policy's page, where "Edit policy" would be. */
export const BuiltinPolicyNote = BuiltinPolicyTag;

/** On the Policies page, beside "Manage automations" and "Add policy". */
export const BuiltinPoliciesButton = () => (
  <Button
    variant="secondary"
    onClick={() => browserHistory.push(BUILTIN_POLICIES_PATH)}
  >
    Built-in policies
  </Button>
);
