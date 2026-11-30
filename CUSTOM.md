# Custom changes to upstream Fleet

Every line we changed in an upstream file is listed here, marked `CUSTOM: <feature>`.
After a merge/rebase, `git grep -n "CUSTOM:"` must find each hook below (it also finds
our own files, which carry a `CUSTOM:` header). The `Test...HooksPresent` tests in
`server/service/custom_*_test.go` fail if a hook goes missing.

## Core (shared by all backend features)

`server/service/custom.go` holds the only two entry points Fleet's backend calls. A new
backend feature adds a line there, not another hook in Fleet's files.

| File | Hook | Purpose |
|------|------|---------|
| `cmd/fleet/serve.go` | `service.InitCustom(ctx, ds, dbConns, logger) // CUSTOM: core` | Start every custom feature (tables, background jobs, DB + authz for endpoints) |
| `server/service/handler.go` | `attachCustomRoutes(ue) // CUSTOM: core` | Register every custom endpoint (after `ue.HandlerRegistry = registry`) |
| `frontend/index.scss` | `@import "custom/**/*.scss"; // CUSTOM: core …` (must stay the LAST line) | Load every `frontend/custom/**/_styles.scss`, after Fleet's styles so ours can override |

## Feature: hostnames (custom host display names)

Our files (never conflict on merge):

- `server/service/custom_host_names.go` — table, endpoints, overlay (host responses and activities), initial-name backfill
- `server/datastore/mysql/custom_host_names.go` — extra SQL so host search also matches custom names
- `server/activity/api/custom_overlay.go` — function variable the activity endpoints call (keeps that package free of Fleet dependencies)
- `server/fleet/custom.go` — `CustomHostNamesReady` switch shared by the service and datastore packages
- `server/service/custom_host_names_test.go` — unit tests incl. hook tests
- `server/service/integration_custom_host_names_test.go` — MySQL/HTTP integration test
- `frontend/custom/HostNameEditor/` — edit button + dialog, API client, Jest tests

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| (core) | `InitCustomHostNames` and `attachCustomHostNameRoutes`, called from `custom.go` | Create `custom_host_names`, start backfill, register the two endpoints |
| `server/service/hosts.go` (`hostDetailResponseForHost`) | `return customApplyHostDetailName(ctx, &fleet.HostDetailResponse{ // CUSTOM: hostnames` … `}), nil // CUSTOM: hostnames` (2 lines) | Display name in host details + "My device" |
| `server/service/hosts.go` (`listHostsEndpoint`) | `HostResponseIterator: customOverlayHostNames(ctx, hostResponseIterator()), // CUSTOM: hostnames` | Display name in hosts table |
| `server/service/labels.go` (`listHostsInLabelEndpoint`) | `Hosts: customApplyHostNames(ctx, hostResponses)` … `// CUSTOM: hostnames` | Display name in hosts table filtered by label |
| `server/datastore/mysql/mysql.go` (`hostSearchLike`) | `return customHostSearchLike(sql, params, base, args, match, len(columns)) // CUSTOM: hostnames, groups` (was `return base, args`) | Host search (hosts list, its count, hosts in a label, target picker) also matches custom names. Only active once `fleet.CustomHostNamesReady` is set at startup. Shared with the groups feature: a search for `group:<name>` becomes an exact filter on the host's group |
| `server/activity/internal/service/handler.go` (`listActivitiesEndpoint`, `listHostPastActivitiesEndpoint`) | `Activities: api.ApplyCustomActivityOverlay(ctx, activities), // CUSTOM: hostnames` (2 lines) | Activity feed (dashboard and host page) shows current display names |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `// CUSTOM: hostnames` + `import HostNameEditor from "custom/HostNameEditor";` (line 2–3; the import sorter requires this position) | Import |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `{/* CUSTOM: hostnames */}` + `<HostNameEditor host={summaryData} deviceUser={deviceUser} />` | Edit button next to the host name |

Custom tables (created at startup with `CREATE TABLE IF NOT EXISTS`, outside Fleet migrations, no FKs):

- `custom_host_names (host_id INT UNSIGNED PK, name VARCHAR(255), updated_at)`

Custom API endpoints:

- `GET /api/latest/fleet/custom/hosts/{id}/name` → `{host_id, display_name, original_name}` (host read access)
- `PUT /api/latest/fleet/custom/hosts/{id}/name` body `{"name": "..."}` (host write access: admin, maintainer)

## Feature: usedby ("Used by" email)

Replaces Fleet's host-page User card (its IdP fields are Premium-only) with our own card
showing one "Used by" email. The email is Fleet's `custom` device mapping, saved with
Fleet's free `PUT /api/latest/fleet/hosts/{id}/device_mapping` (host write access). No
custom table.

Removing it (since 2026-11-30, on the user's request; before that it could only be
changed): saving the edit dialog with an empty field. Fleet has no call that removes a
custom email, so that goes to one endpoint of our own,
`DELETE /api/latest/fleet/custom/hosts/{id}/used_by` (host write access, like Fleet's PUT).
It removes the host's `custom_override` and `custom_installer` emails through Fleet's own
datastore method (`ReplaceHostDeviceMapping`); emails from other sources stay.

Our files:

- `frontend/custom/UsedByCard/` — card, edit dialog, API client, Jest tests (incl. `usedByPriority.tests.tsx` for the column order)
- `server/service/custom_used_by.go` — the remove endpoint (`InitCustomUsedBy` and `attachCustomUsedByRoutes`, called from `custom.go`)
- `server/service/custom_used_by_test.go`, `custom_used_by_mysql_test.go` — hook test, permissions, removal against a real database

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `// CUSTOM: usedby` + `import UserCard from "custom/UsedByCard";` (top of imports; replaces the removed `import UserCard from "../cards/User";`) | Our card instead of Fleet's User card |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `hostId={host.id} // CUSTOM: usedby` (first prop of `<UserCard`) | Host id needed to save |
| `frontend/pages/hosts/details/DeviceUserPage/DeviceUserPage.tsx` | same import swap as above | Read-only "Used by" on the end-user My device page |
| `frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx` (`sourcePriority`) | `if (source === "custom") return 0.5; // CUSTOM: usedby` | Hosts table "User email" column shows the Used by email before Chrome profile emails |
| `frontend/pages/hosts/ManageHostsPage/HostTableConfig.tests.tsx` | `expect(primaryEmail).toBe("custom1@acmecorp.com"); // CUSTOM: usedby …` | Upstream test updated for the new order (was expecting the Chrome email) |

Our card accepts all of Fleet's User card props, so if Fleet adds or renames one,
TypeScript fails the build instead of silently breaking.

## Feature: bitlocker (BitLocker + recovery key escrow, Windows)

No hooks in upstream files: built only on Fleet free scripts, policies and the REST API.
See `custom/bitlocker/README.md`.

- `custom/bitlocker/bitlocker-escrow.ps1` — Fleet script (enable BitLocker, escrow encrypted recovery password, rotate)
- `custom/bitlocker/bitlocker-policies.yml` — "BitLocker is on (C:)", "BitLocker key protectors are ours (C:)"
- `custom/bitlocker/fleet-bitlocker-recovery` — IT recovery tool (decrypts locally; `--backup` saves all encrypted keys to files)
- `custom/bitlocker/test_recovery.py` — tests for the tool
- `custom/escrow/escrow.crt` — public escrow certificate (also for FileVault later). The private key is never in the repo or on the Fleet server.

## Feature: recoverykeys (recovery key card on the host page)

Shows a Windows host's escrowed BitLocker recovery key in Fleet's UI: blurred placeholder,
"Show key" and "Copy key". The server decrypts with the escrow key pair it is given through
environment variables (decision 2026-11-23: one-click reveal, so the private key IS on the
server). Every reveal is recorded; a reveal that can't be recorded is refused.

Our files:

- `server/service/custom_recovery_keys.go` — escrow parsing, decryption, endpoints, view log
- `server/service/custom_recovery_keys_test.go`, `custom_recovery_keys_mysql_test.go` — tests
- `server/service/testdata/custom_recovery_keys/` — throwaway key pair + real-format output
- `frontend/custom/RecoveryKeyCard/` — card, API client, Jest tests

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| (core) | `InitCustomRecoveryKeys` and `attachCustomRecoveryKeyRoutes`, called from `custom.go` | Load the escrow key, create the view log table, register the endpoints |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `// CUSTOM: recoverykeys` + `import RecoveryKeyCard from "custom/RecoveryKeyCard";` (top of imports) | Import |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `{/* CUSTOM: recoverykeys */}` + `<RecoveryKeyCard host={host} className={defaultCardClass} />` (before `<LabelsCard`) | The card (renders only for Windows hosts) |

Server configuration (environment variables of the Fleet server; without them the card
shows the key's status but cannot reveal it):

- `CUSTOM_ESCROW_PFX_FILE` — path to `escrow.pfx` inside the container
- `CUSTOM_ESCROW_PFX_PASSPHRASE` — its passphrase

Custom tables:

- `custom_recovery_key_views (id, host_id, recovery_key_id, user_id, user_email, viewed_at)` — one row per reveal

Reads (read-only) Fleet's `host_script_results`: the newest finished run of a host whose
output contains `FLEET-BITLOCKER-ESCROW v1` and an encrypted block.

Only the host record's own runs are read. A device that is deleted from Fleet and enrolls
again gets a NEW host record (new ID), and the card then shows no key although the old
record's script outputs are still in the database (Fleet sets `host_deleted_at`, the rows
stay). That is deliberate (decision 2026-11-30, after a security review of the opposite):
"the same computer" can only be told by the hardware UUID or serial the device itself
reports, so carrying the key over would offer a deleted (for example stolen) laptop's key
to any device claiming its identity. The card says so, and the script has to run again.

Custom API endpoints:

- `GET /api/latest/fleet/custom/hosts/{id}/recovery_key` → status without the password: `{configured, available, recovery_key_id, volume, escrowed_at, last_viewed_at, last_viewed_by}` (host read access)
- `POST /api/latest/fleet/custom/hosts/{id}/recovery_key/reveal` → `{recovery_key_id, recovery_password, ...}` and records the view (host write access: admin, maintainer)

## Feature: addhosts (our installer command in the Add hosts dialog)

The Windows tab of Fleet's Add hosts dialog shows the command that builds the agent with
our tray app (see the trayapp feature): our `./build/fleetctl`, `CUSTOM_FLEET_DESKTOP=...`
in front, `--disable-updates`, the server certificate and the output file. Frontend only.
The build machine's paths (certificate, output file) are constants in
`frontend/custom/AddHosts/installerCommand.tsx` (`BUILD_MACHINE`); change them there when
the admin PC or the server's certificate changes.

Unchanged, still Fleet's standard command: macOS (our Mac tray app is not built yet),
Linux, the Server option (no tray app) and the Advanced tab.

Our files: `frontend/custom/AddHosts/` (command, help text, Jest tests, and `_styles.scss`,
which makes the dialog's command box tall enough for our longer command),
`server/service/custom_add_hosts_test.go` (hook test).

| File | Hook | Purpose |
|------|------|---------|
| `frontend/components/AddHostsModal/PlatformWrapper/PlatformWrapper.tsx` | `// CUSTOM: addhosts` + `import { customInstallerCommand, customInstallerHelp } from "custom/AddHosts";` (first import) | Import |
| `frontend/components/AddHostsModal/PlatformWrapper/PlatformWrapper.tsx` | `value={customInstallerCommand(packageType, renderInstallerString(packageType))} // CUSTOM: addhosts` (was `value={renderInstallerString(packageType)}`, in the last `InputField`) | The command shown and copied |
| `frontend/components/AddHostsModal/PlatformWrapper/PlatformWrapper.tsx` | `helpText={customInstallerHelp(packageType, renderInstallerString(packageType), packageTypeHelpText)} // CUSTOM: addhosts` (was `helpText={packageTypeHelpText}`) | Where to run it |

## Feature: hostactions (Restart and Shut down in the host's Actions dropdown)

Two entries in the host page's Actions dropdown, right after Fleet's "Run script" and only
where Fleet offers that one (same people, same devices), for macOS and Windows hosts. Each
asks for confirmation, then our endpoint hands a built-in script (one per platform, in
`server/service/custom_host_actions.go`) to Fleet's own `RunHostScript`: Fleet's checks
apply unchanged, and the run shows in the host's activity. Both scripts wait one minute
before the device goes down, so the user is warned and the agent can report the result.

Our files:

- `server/service/custom_host_actions.go` — scripts, endpoint (`InitCustomHostActions` and `attachCustomHostActionRoutes`, called from `custom.go`)
- `server/service/custom_host_actions_test.go`, `custom_host_actions_mysql_test.go` — scripts, permissions, hooks, queueing against a real database
- `frontend/custom/HostActions/` — dropdown entries, confirmation dialog, API client, Jest tests

| File | Hook | Purpose |
|------|------|---------|
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx` | `// CUSTOM: hostactions` + `import { addHostQuickActions, withHostQuickActions } from "custom/HostActions";` | Import |
| same file | `addHostQuickActions(options, hostPlatform); // CUSTOM: hostactions` (right after `generateHostActionOptions({...});`, before the groups line) | Adds the entries |
| same file | `onChange={withHostGroupAction(withHostQuickActions(onSelect))} // CUSTOM: groups, hostactions` (shared with groups) | Our entries open our dialog; every other one goes on to Fleet |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `// CUSTOM: hostactions` + `import { HostQuickActions } from "custom/HostActions";` | Import |
| same file | `{/* CUSTOM: hostactions */}` + `<HostQuickActions host={summaryData} deviceUser={deviceUser} />` (after `<HostGroupPicker`) | Holds the confirmation dialog |

Custom API endpoint: `POST /api/latest/fleet/custom/hosts/{id}/actions/{restart|shutdown}`
(needs the right to run scripts on the host: admin, maintainer). No custom table.

Further actions (lock, reset, change password) belong in this feature; the dropdown and
header hooks above already cover them.

## Feature: theme / branding (accent color, favicon)

Frontend only. No backend code.

Our files:

- `frontend/custom/theme/_styles.scss` — redefines Fleet's accent CSS variables
  (`--core-fleet-green`, `-over`, `-down`) as `#ff5b00` and darker shades for light and dark
  mode, and the dashboard chart's green scale as an orange scale. Status colors (success,
  error, warning) are left alone on purpose.
- `frontend/custom/branding/favicon.png` — the company mark, 256x256. Kept out of `assets/`
  because `make generate` runs `git clean -fx assets`; must stay above 8 KB or webpack
  inlines it (see the README there).
- `server/service/custom_theme_test.go` — hook test. It also fails if Fleet stops defining
  the accent variables our override relies on.

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| (core) | the `frontend/index.scss` import above | Loads the theme stylesheet |
| `frontend/templates/react.ejs` | `<!-- CUSTOM: branding -->` + `<link rel="icon" type="image/png" href="{{.URLPrefix}}<%= require('../custom/branding/favicon.png') %>" />` (replaces Fleet's `favicon.ico` link) | Browser tab icon |

Not changed: `frontend/templates/enroll-ota.html` (iOS/Android enrollment page, not used by us)
still links Fleet's favicon and uses Fleet's green.

## Feature: hostcolumns (hosts table default columns)

| File | Hook | Purpose |
|------|------|---------|
| `frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx` (`defaultHiddenColumns`) | `// CUSTOM: hostcolumns (...)` comment above the list; `"device_mapping",` and `"hardware_serial",` removed from it | "User email" (our Used by email) and "Serial number" show by default. Users who already saved their own column choice keep it |

Test: `frontend/custom/hostsTable/hostColumns.tests.ts`.

## Feature: groups (device groups with their own policies)

A host is in at most one group (assigned by hand). A policy assigned to one or more groups
applies only to the hosts in those groups; a policy with no group applies to every host. The
policy's own platform setting still applies, so one group can hold Macs and PCs. Built on our
own tables: Fleet's label targeting for policies (Premium) is NOT switched on.

Our files:

- `server/service/custom_groups.go` — tables, endpoints, clean-up of stored policy results
- `server/datastore/mysql/custom_groups.go` — the SQL our hooks add (policy scope, `group:` search)
- `server/fleet/custom.go` — `CustomGroupsReady` switch (off until all three tables exist)
- `server/service/custom_groups_test.go`, `custom_groups_mysql_test.go`, `server/datastore/mysql/custom_groups_test.go` — tests
- `frontend/custom/Groups/` — Groups page, cells/columns, host header group + dialog, Actions-dropdown helpers, API client, styles, Jest tests, `testHandlers.ts` (see the test-setup hook)

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| (core) | `InitCustomGroups` and `attachCustomGroupRoutes`, called from `custom.go` | Create the tables, register the endpoints |
| `server/datastore/mysql/policies.go` (`policyQueriesForHostInScope`) | `stmt, args = customGroupPolicyScope(stmt, args, host.ID) // CUSTOM: groups` (after the `if restrictToPolicyIDs != nil` block) | Which policies a host is sent, and which results Fleet accepts from it |
| `server/datastore/mysql/hosts.go` (`ListPoliciesForHost`) | `query, args = customGroupPolicyScope(query, args, host.ID) // CUSTOM: groups` (before the `SelectContext`) | Which policies the host's page (and My device) lists |
| `server/datastore/mysql/mysql.go` (`hostSearchLike`) | the shared search hook listed under hostnames | `group:<name>` host filter |
| `server/service/orbit.go` (`EnrollOrbit`) | `customGroupsOnEnroll(ctx, host.ID, enrollSecret) // CUSTOM: groups` (right after the error check of `svc.ds.EnrollOrbit`) | The agent enrolls: put the host in the group its enroll secret is linked to, unless it already has a group |
| `server/service/osquery.go` (`EnrollOsquery`) | same line (right after the error check of `svc.ds.EnrollOsquery`) | Same when osquery enrolls (also covers plain osquery without the agent) |
| `frontend/router/index.tsx` | `// CUSTOM: groups` + `const LazyCustomGroupsPage = lazyPage(...)` (before `LazyManageLabelsPage`) | Lazy import of the page |
| `frontend/router/index.tsx` | `{/* CUSTOM: groups */}` + two `<Route path="groups..." />` lines (before `<Route path="labels">`) | `/groups` and `/groups/:group_id` |
| `frontend/components/top_nav/SiteTopNav/navItems.ts` | `// CUSTOM: groups` + the `Groups` item (last in `navItems`) | Top navigation entry |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `// CUSTOM: groups` + `import { HostGroupPicker } from "custom/Groups";` | Import |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `{/* CUSTOM: groups */}` + `<HostGroupPicker host={summaryData} deviceUser={deviceUser} />` (after `<HostNameEditor`) | Group next to the host name; also holds the "Change group" dialog |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx` | `// CUSTOM: groups` + `import { addHostGroupAction, withHostGroupAction } from "custom/Groups";` | Import |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx` | `addHostGroupAction(options, isGlobalAdmin \|\| isGlobalMaintainer); // CUSTOM: groups` (right after `generateHostActionOptions({...});`) | "Change group" as the first entry of the host page's Actions dropdown (admins, maintainers) |
| `frontend/pages/hosts/details/HostDetailsPage/HostActionsDropdown/HostActionsDropdown.tsx` | `onChange={withHostGroupAction(withHostQuickActions(onSelect))} // CUSTOM: groups, hostactions` (was `onChange={onSelect}`; shared with hostactions) | Our action opens our dialog; every other action goes on to Fleet's handler |
| `frontend/test/default-handlers.ts` (test setup only) | `// CUSTOM: groups` + `import customGroupHandlers from "custom/Groups/testHandlers";`, and `...customGroupHandlers, // CUSTOM: groups` (last entry of `handlers`) | Default answers for our two list endpoints in Fleet's own Jest suites. Without them the group next to a host makes a real network request and Fleet's host-page timer tests hang |
| `frontend/pages/hosts/ManageHostsPage/HostTableConfig.tsx` | `// CUSTOM: groups` + `import { hostGroupColumn } from "custom/Groups";`, and `hostGroupColumn as IHostTableColumnConfig, // CUSTOM: groups` (before the `// Fleet` column) | "Group" column in the hosts list |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` | `// CUSTOM: groups` + `import { HostGroupFilter, useHostSearchFromUrl } from "custom/Groups";` (first import) | Import |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` | `const customTableKey = useHostSearchFromUrl(queryParams.query, searchQuery, setSearchQuery); // CUSTOM: groups` (right after the `searchQuery` state) | Fleet's page reads the search text from the address bar only when it opens; this follows later changes (our filter, a group link clicked inside the list) |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` | `key={customTableKey} // CUSTOM: groups` (first prop of the hosts `<TableContainer`) | The table's search box cannot be given new text from outside, so the table is rebuilt when the search changed elsewhere |
| `frontend/pages/hosts/ManageHostsPage/ManageHostsPage.tsx` | `{/* CUSTOM: groups */}` + `<HostGroupFilter search={searchQuery} location={location} router={router} isDisabled={isTrulyEmpty} />` (after `<LabelFilterSelect`, inside `__filter-dropdowns`) | "All groups / <group> / No group" filter beside the status and label filters |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx` | `// CUSTOM: groups` + `import { policyGroupsColumn } from "custom/Groups";`, and `policyGroupsColumn as IDataColumn, // CUSTOM: groups` (before the Automations column) | "Groups" column in the policies list |

The hosts page's group filter works through the host search the server already handles:
`group:<name>` (exact), and `group:` with no name for the hosts that are in no group. So
the list, its count, the export and the bulk actions follow it with no further hook; the
price is that the search box holds the filter and cannot add a text search to it (status
and label filters do combine).

Custom tables:

- `custom_groups (id, name UNIQUE, description, created_at, updated_at)`
- `custom_group_hosts (host_id PK, group_id, updated_at)` — one group per host
- `custom_group_policies (policy_id, group_id, created_at)` — PK on both
- `custom_group_state (id, version, swept_version, changed_at)` — one row: when assignments last changed, and whether the clean-up of stored policy results has run since (it runs 15 minutes after the last change)
- `custom_group_enroll_secrets (group_id PK, secret_sha256 UNIQUE, updated_at)` — the enroll secret that puts new devices in a group. Holds the SHA-256 of the secret, never the secret; the link follows the secret's value, so editing or deleting the secret in Fleet ends it

Reads (read-only) Fleet's `hosts`, `policies`, `policy_membership` and `enroll_secrets`. Stored policy results
are only removed through Fleet's own datastore methods (`ClearHostPolicyMembershipForPolicies`),
and only after the assignments have settled.

Custom API endpoints (read: anyone who can list hosts; write: admin, maintainer):

- `GET /api/latest/fleet/custom/groups`, `POST .../groups` `{name, description}`
- `GET|PATCH|DELETE .../groups/{id}` (delete is refused with 409 while the group has policies)
- `PUT .../groups/{id}/policies` `{policy_ids}` (replaces the set)
- `POST .../groups/{id}/hosts` `{host_ids}` (adds or moves hosts)
- `GET|PUT .../custom/hosts/{id}/group` `{group_id}` (`null` = no group)
- `GET .../groups/assignments` → `{host_groups, policy_groups}` for the columns
- `GET .../groups/enroll_secrets` → Fleet's global enroll secrets with the group each leads to. Returns the secrets, so it needs Fleet's own permission to read enroll secrets (admin, maintainer)
- `PUT .../groups/{id}/enroll_secret` `{secret_id}` (the `id` from the list; `null` removes it; 409 if another group uses that secret)

## Feature: trayapp (our own tray app in the agent)

The tray app on devices ("Fleet Desktop", `orbit/cmd/desktop`, MIT) with our icon and a
shorter menu: the version line and "App catalog" (a placeholder that does nothing yet).
"My device" and "About Fleet" are gone. Build steps: `custom/fleetd/README.md`.

Own files:

- `orbit/cmd/desktop/custom_tray.go`, `custom_tray_windows.go`, `custom_tray_other.go`: swap
  the icon by assigning Fleet's `iconDark` variable at start-up (no hook in Fleet's files)
- `orbit/cmd/desktop/custom_tray.ico`, `custom_tray.png`: made from `custom/fleetd/tray-icon.png`
  by `go run custom/fleetd/make_tray_icons.go`
- `orbit/cmd/desktop/menu/custom_menu.go` (+ test): decides which of Fleet's menu items reach the tray
- `orbit/pkg/packaging/custom_desktop.go` (+ test): puts our tray app into the installer

| File | Hook | Purpose |
|------|------|---------|
| `orbit/cmd/desktop/desktop.go` | `menuManager := menu.NewManager(version, menu.NewCustomFactory(menu.NewSystrayFactory())) // CUSTOM: trayapp` (was `menu.NewManager(version, menu.NewSystrayFactory())`) | Our menu |
| `orbit/pkg/packaging/windows.go` (`BuildMSI`) | `updatesData, err := customInitializeUpdates(opt, updateOpt) // CUSTOM: trayapp` (was `InitializeUpdates(updateOpt)`) | `fleetctl package --type=msi` packs our tray app when `CUSTOM_FLEET_DESKTOP` is set |
| `orbit/pkg/packaging/macos.go` (`BuildPkg`) | same line | Same for `--type=pkg` |

The menu hook relies on the titles Fleet gives its items ("My device", "About Fleet") and the
icon swap on `systray.SetTemplateIcon(iconDark, iconDark)`; `TestCustomMenu` and
`TestCustomTrayAppHooksPresent` fail if a merge changes either.

Not used: `fleetctl updates` (running our own update server). That tooling is in
`ee/fleetctl/` (commercial licence). Installers with our tray app are built with updates off.
