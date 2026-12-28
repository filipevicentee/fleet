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
| `server/service/orbit.go` (`SaveHostScriptResult`) | `customOnScriptResult(ctx, hsr) // CUSTOM: core` (right after the error check of `svc.ds.SetHostScriptExecutionResult`) | Tells our code that a device reported a script's result. Hands over and returns at once (the work runs in the background and can never fail the device's request). Without it no recovery key is stored and automatic runs are only followed up by the once-a-minute catch-up |
| `server/service/orbit.go` (`GetHostScript`) | `script, err = customOnScriptFetch(ctx, host.ID, script, err) // CUSTOM: core` (between `script, err := svc.ds.GetHostScriptExecutionResult(ctx, execID)` and its error check) | A device is about to be handed a script. Fleet keeps no record of that; for an erase we need it: the fetch is recorded (from then on the erase cannot be withdrawn) and a withdrawn erase is not handed over (Fleet's own "not found" answer). Every other script passes through unchanged, without a database call. Without it Fleet cannot tell whether a device already has an erase, so "withdrawn" would prove nothing: see "erase" |
| `server/service/handler.go` | `attachCustomPublicRoutes(ne) // CUSTOM: core` (right after `ne := newNoAuthEndpointer(svc, opts, r, apiVersions...)`) | Endpoints reached with no login at all. Today one: the download address Windows' MDM client is given for the agent installer (see "agentprotection"). Without it that download answers 404 and a removed agent is never put back |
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

## Core, continued: shared state of the newer backend features

`server/service/custom.go` also holds what notifications, script runs, the recovery key
store and policy automation share: `InitCustomCore` (called from `InitCustom`), their
tables' creation, ONE background loop (`customCoreLoop`, a pass a minute, each step
independent and panic-safe, a MySQL `GET_LOCK` so two servers on one database never both
act), `customCoreAuthorize` (first check of every endpoint of these features), and
`custom_settings (name PK, value)` for the few values they keep (the automation switch,
the new-device watermark, "old keys imported").

`frontend/custom/Quiet.tsx` is the error boundary every small piece embedded in a Fleet
screen is wrapped in (it renders nothing if it breaks).

## Feature: bitlocker + recoverykeys (BitLocker, Fleet's own recovery key store)

Reworked 2026-12-02. The BitLocker script is built into the server, and keys are kept in
our own table instead of only in Fleet's script results. See `custom/bitlocker/README.md`.

Since "Lock device" (2026-12-07, section "lock"): the BitLocker script is not queued for
a device with a live lock (card buttons, policy automation, the key replacement after an
unlock all go through `customQueueBitLockerUnlessLocked`), and `bitlocker-escrow.ps1`
does not put a TPM protector back on a drive that was locked from Fleet and has not
restarted since (`Test-LockedFromFleet`).

How a key gets in, and why in these steps:

1. The server queues `custom_scripts/bitlocker-escrow.ps1` on a device (a policy failed, or
   a button). If Fleet does not hold the device's key, the script prints it, encrypted to
   the server's escrow certificate. It removes nothing.
2. The result arrives (the `customOnScriptResult` hook). The key is stored in
   `custom_recovery_key_store` only if (a) the run is one our server queued with that
   script, (b) the server can open the ciphertext, (c) the one-time value of that run is
   inside the encrypted part, and (d) the key ID does not already have another recovery
   password. (b)–(d) exist because the certificate is public: without them anyone able to
   run a script could have a block copied from another device's script results stored as
   that device's key (security review 2026-12-02).
3. The server queues `custom_scripts/bitlocker-confirm.ps1`: "Fleet holds key X, for the
   enrolment with fingerprint F" (F = SHA-256 of the host's orbit node key). Only that
   script removes the device's other recovery passwords, and it writes the note the
   "Recovery key is stored in Fleet" policy reads (`HKLM\SOFTWARE\FleetCustom\RecoveryKey`).
4. When the confirm result arrives the key counts as confirmed and older keys as replaced.

A device that is deleted from Fleet and enrolls again gets a NEW host record and is never
given the old record's key (decision 2026-11-30, after a security review of the opposite:
"the same computer" can only be told by the hardware UUID or serial the device itself
reports). Its script sends the key again, to the new record. Keys of deleted devices stay
in the store as the **archive**, which only global admins can search and open.

Our files:

- `server/service/custom_scripts/bitlocker-escrow.ps1`, `bitlocker-confirm.ps1` — the two device scripts, embedded in the server binary
- `server/service/custom_scripts.go` — built-in scripts, queueing a script through Fleet's own datastore method, our record of every run, what happens when a run ends, the activity-feed overlay (see "scripts" below)
- `server/service/custom_recovery_keys.go` — the store, taking a key in, confirming, reveal, "Replace key", the archive, the one-time import of keys from the first version
- `server/service/custom_scripts_powershell_test.go` — runs both scripts in real Windows PowerShell against a pretend disk (skipped where there is no `powershell.exe`)
- `server/service/custom_recovery_keys_test.go`, `custom_recovery_keys_mysql_test.go`, `custom_core_helpers_test.go` — tests
- `server/service/testdata/custom_recovery_keys/` — throwaway key pair + real-format output
- `frontend/custom/RecoveryKeyCard/` — host-page card, archive page, API client, Jest tests
- `custom/bitlocker/` — policies, README, the command-line recovery tool and its tests
- `custom/escrow/escrow.crt` — public escrow certificate (reference copy; the scripts get the certificate from the key pair the server was given)

Hooks in upstream files:

| File | Hook | Purpose |
|------|------|---------|
| (core) | `InitCustomRecoveryKeys`, `InitCustomCore`, `attachCustomRecoveryKeyRoutes`, called from `custom.go`; the `customOnScriptResult` hook in `orbit.go` | Load the escrow key, create the tables, register the endpoints, take keys in |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `// CUSTOM: recoverykeys` + `import RecoveryKeyCard from "custom/RecoveryKeyCard";` (top of imports) | Import |
| `frontend/pages/hosts/details/HostDetailsPage/HostDetailsPage.tsx` | `{/* CUSTOM: recoverykeys */}` + `<RecoveryKeyCard host={host} className={defaultCardClass} />` (before `<LabelsCard`) | The card (renders only for Windows hosts) |
| `frontend/router/index.tsx` | `// CUSTOM: recoverykeys` + `const LazyCustomRecoveryKeyArchivePage = lazyPage(...)` | Archive page, loaded on demand |
| `frontend/router/index.tsx` | `{/* CUSTOM: recoverykeys */}` + `<Route path="recovery-keys/archive" component={LazyCustomRecoveryKeyArchivePage} />` | `/recovery-keys/archive` |

Server configuration (environment variables of the Fleet server). Since the rework the
whole feature needs them: without the key pair the script cannot be built and no key is
stored or shown.

- `CUSTOM_ESCROW_PFX_FILE` — path to `escrow.pfx` inside the container
- `CUSTOM_ESCROW_PFX_PASSPHRASE` — its passphrase

Custom tables:

- `custom_recovery_key_store (id, host_id, platform, recovery_key_id, volume, cms, escrowed_at, execution_id, stored_at, confirm_run_id, confirmed_at, superseded_at, host_name, host_hostname, host_serial, host_uuid, computer)` — one row per key; `cms` is ciphertext only; the `host_*` columns are a copy of the device's names, refreshed every minute while the device exists, so a key can be found after its device was deleted. `platform` is there for FileVault later.
- `custom_recovery_key_views (id, host_id, recovery_key_id, user_id, user_email, viewed_at)` — one row per key shown

Reads (read-only) Fleet's `host_script_results`, once: the import of keys the first version
left there.

Custom API endpoints:

- `GET /api/latest/fleet/custom/hosts/{id}/recovery_key` → `{configured, keys: [{recovery_key_id, volume, stored_at, confirmed}], busy, last_viewed_at, last_viewed_by}`; never a password (host read access). Two keys while one is being replaced.
- `POST /api/latest/fleet/custom/hosts/{id}/recovery_key/reveal` → the keys with their passwords; records the view and a "Recovery key shown" notification (host write access AND the right to run scripts: admin, maintainer)
- `POST /api/latest/fleet/custom/hosts/{id}/recovery_key/run` body `{"replace": bool}` → runs the built-in script: store the key, or with `replace` make a new one (the right to run scripts on the host). Refused while one of the two BitLocker scripts is under way on the device.
- `GET /api/latest/fleet/custom/recovery_keys/archive?query=` → keys of deleted devices (global admin only)
- `POST /api/latest/fleet/custom/recovery_keys/archive/{id}/reveal` → one of them; recorded like any reveal (global admin only)

## Feature: scripts (scripts our server runs by itself)

`server/service/custom_scripts.go`. Every script our features run goes through
`customQueueScript`: Fleet's own checks for "Run script" (scripts switched off, agent
without scripts, plain osquery), then Fleet's `ds.NewHostScriptExecutionRequest`, then a
row in `custom_script_runs`. So a run reaches the device, shows in the host's activity and
can be canceled like any other script. No policy ID is set on the runs: Fleet's own policy
automation code (Premium) never sees them.

When a run ends (`customScriptRunFinished`, from the hook; `customScriptRunsCatchUp`, once
a minute, for results we were not told about, follow-ups that did not finish, and runs
canceled in Fleet): the run is claimed (`finished_at`), followed up (recovery keys, "Script
failed" notification or its closing, a refetch request so the device's policies show the
effect within minutes), then marked `handled_at`.

In the activity feed a run of ours gets its script's name, and "Fleet" as the one who ran
it when nobody clicked (`customOverlayScriptRuns`, chained into the existing activity
overlay; stored activities are not changed).

- Table: `custom_script_runs (id, host_id, host_name, script, script_name, source, policy_id, policy_name, user_email, execution_id, queued_at, finished_at, exit_code, summary, nonce, handled_at)`. `script` is `builtin:<name>` or `saved:<id of a saved script>`; `source` is `policy`, `system` or `user`; `summary` is one line of the output (the `ERROR:` line of a failed run).
- Endpoint: `GET /api/latest/fleet/custom/script_runs` → the newest 500 runs (whoever may list hosts); `?policy_id=N` narrows it to the runs that policy started (a policy's own page); `?before_id=N` reads on with the runs older than that one (the console's export)

## Feature: automation (what happens when a device fails a policy)

Each policy is set to: check only (stock Fleet), notify, or run a script and notify if the
device still fails afterwards. Our own engine on our own tables; Fleet's policy automations
(Premium) are neither used nor switched on. Rules are in the header of
`server/service/custom_automation.go`; the ones that are easy to get wrong:

- Only a failing answer starts anything. A script runs for a device that is online and
  reported its policies in the last 6 hours.
- The built-in BitLocker script is not run on a device that is being locked from Fleet,
  or is locked (section "lock"): nothing is counted or notified, the device is looked at
  again when the lock is over.
- After a run: wait until the script finished and the policy's waiting time is over, ask
  the device to report, and judge it on THAT report (`hosts.policy_updated_at` after the
  end of the waiting time; `policy_membership.updated_at` only changes when the answer
  changes, so it cannot be used for this).
- One run per device when several policies want the same script (the second joins the run
  that is queued or running; for the BitLocker script also a confirmation that is on its way).
- A run canceled in Fleet means "not on this device": nothing more is tried for that failure.
- When the device passes, everything about the failure is forgotten.
- A script a policy can run: the built-in BitLocker script, or a saved script (`.ps1` for
  Windows, `.sh` for macOS; Controls → Scripts). Only Windows and macOS devices get scripts.

Our files: `server/service/custom_automation.go`, `custom_automation_mysql_test.go`,
`custom_notifications_test.go` (hook test), `frontend/custom/PolicyAutomation/` ("On
failure" column, dialog, API client, Jest tests; `PolicyPage.tsx` for a policy's own page).

On a policy's own page (`/policies/:id`) the same setting is shown among the policy's
properties ("On failure", opening the same dialog), and the "Automation runs" section lists
the scripts our Fleet ran because a device failed that policy
(`GET /custom/script_runs?policy_id=`). That section stands where Fleet's own list of the
same name was: Fleet's list could, in the free version, only ever show Fleet's own webhook
and ticket automations (those firings are still in the Activity feed). Fleet's "Reset
policy" button is kept, calling Fleet's own endpoint; resetting clears the device's
results, so our engine starts afresh for it.

| File | Hook | Purpose |
|------|------|---------|
| (core) | `attachCustomAutomationRoutes`, the loop step `customAutomationRun` (every minute) and `customAutomationNoAnswer` (every 10 minutes) in `custom.go` | Endpoints and engine |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx` | `// CUSTOM: automation` + `import { policyAutomationColumn } from "custom/PolicyAutomation";` | Import |
| same file | `policyAutomationColumn as IDataColumn, // CUSTOM: automation` (after the groups column) | "On failure" column; click opens the dialog (admins, maintainers) |
| `frontend/pages/policies/details/PolicyDetailsPage/PolicyDetailsPage.tsx` | `// CUSTOM: automation (our runs stand in for "../components/PolicyAutomationsActivitiesTable")` + `import PolicyAutomationsActivitiesTable, { PolicyOnFailure } from "custom/PolicyAutomation/PolicyPage";` (REPLACES Fleet's import of `../components/PolicyAutomationsActivitiesTable`) | Our runs in the "Automation runs" section. The page's JSX keeps Fleet's name for it, so only this import line differs from upstream. If Fleet changes the props it passes, TypeScript says so |
| same file | `{/* CUSTOM: automation */}` + `<PolicyOnFailure policy={storedPolicy} />` (after `{renderAutomations()}`) | "On failure" among the policy's properties |

Custom tables:

- `custom_policy_automations (policy_id PK, action, script_windows, script_macos, attempts, wait_minutes, when_exhausted, paused, updated_by, updated_at)`
- `custom_policy_automation_state (policy_id, host_id, attempts_used, last_run_id, status)` — what the engine remembers about a device that is failing a policy now
- `custom_policy_no_answer (policy_id, host_id, since, notified)` — online devices without an answer for a policy that applies to them

Reads (read-only) Fleet's `policy_membership`, `policies`, `hosts`, `host_seen_times`, `scripts`.

Custom API endpoints:

- `GET /api/latest/fleet/custom/automation` → `{enabled, policies: {id: settings}, scripts: [...]}` (whoever may read policies)
- `PUT /api/latest/fleet/custom/automation` body `{"enabled": bool}` → the one switch for all automatic script runs (policy write access: admin, maintainer)
- `PUT /api/latest/fleet/custom/automation/policies/{id}` → a policy's settings (policy write access)

## Feature: notifications (the Notifications page)

Things IT should know about, written by our own features into our own table. Needs
attention, and stays open until the problem is gone or someone marks it as done: "Policy
failed", "Fix did not help", "Script failed", "Check not answering" (at most one open entry
per device and subject: the unique `open_key`). A record to read: "Recovery key shown",
"New device added" (new host records are read in ID order from a watermark; no hook in the
enrollment code), "Password changed" (written by the passwords feature when a device
reports that it changed an account's password) and "Password shown" (every reading of such
a password in Fleet). From the erase feature: "Erase requested" and "Erase started"
(records), and "Erase did not happen" (needs attention: the device refused, or accepted
and is still there). From the lock feature: "Lock requested", "Device locked", "Device
unlocked" (records), and "Lock did not happen", "Lock answer unclear", "Locked, not
restarted", "Key not replaced" (need attention).

Our files: `server/service/custom_notifications.go`, `custom_notifications_test.go`,
`frontend/custom/Notifications/` (page with the tabs "Notifications" and "Automatic runs",
the open count in the top menu, API client, styles, Jest tests, `testHandlers.ts`).

| File | Hook | Purpose |
|------|------|---------|
| (core) | `attachCustomNotificationRoutes`, the loop step `customNotifyNewDevices` in `custom.go` | Endpoints, new-device watcher |
| `frontend/components/top_nav/SiteTopNav/navItems.ts` | `// CUSTOM: notifications` + the `{ name: "Notifications", ... }` item (after the Groups item) | "Notifications" in the top menu |
| `frontend/components/top_nav/SiteTopNav/SiteTopNav.tsx` | `// CUSTOM: notifications` + `import { customNavName } from "custom/Notifications/NavBadge";` (line 2–3; the import sorter requires this position) | Import (directly from the file, so the page itself stays out of the main bundle) |
| same file | `{customNavName(name) /* CUSTOM: notifications */}` (was `{name}`; 2 places: the entry while its page is open, and while another one is) | The open count next to the entry's name; every other entry is unchanged |
| `frontend/router/index.tsx` | `// CUSTOM: notifications` + `const LazyCustomNotificationsPage = lazyPage(...)` | Page, loaded on demand |
| `frontend/router/index.tsx` | `{/* CUSTOM: notifications */}` + the two `<Route>`s `notifications` and `notifications/runs` | `/notifications`, `/notifications/runs` |
| `frontend/test/default-handlers.ts` | `// CUSTOM: notifications` + `import customNotificationHandlers from "custom/Notifications/testHandlers";` and `...customNotificationHandlers, // CUSTOM: notifications` | Default answers for our endpoints in Fleet's own Jest suites |

Custom table: `custom_notifications (id, type, host_id, host_name, policy_id, policy_name, script, script_name, actor, detail, subject, link, open_key, created_at, closed_at, closed_by)` (`subject` and `link` are the App catalog's: the app, and the web address typed with a request). From the appcatalog feature: "App requested" and "App install failed" (both need attention); an open "App requested" entry has "Install on this device" beside "Done" for admins and maintainers.

Custom API endpoints:

- `GET /api/latest/fleet/custom/notifications?show=attention|info|closed|all[&type=<kind>][&before_id=<id>]` → the newest 500 (with `before_id` the newest 500 older than that entry: the console's export reads on with it), and `open_count` (whoever may list hosts). `info` is every kind that does not need attention. `type` narrows to one kind (the second dropdown on the page, "All types" + every kind); it must be one of `customNotificationTypes` (422 otherwise) and is part of the query, so the 500 are of that kind and older entries are found. A NEW KIND goes in three places: the constants, `customNotificationTypes` (a test compares the two) and `TYPE_LABELS` in `NotificationsPage.tsx` (the same test checks it; the dropdown is built from it). No search box and no separate tab, on the user's decision
- `GET /api/latest/fleet/custom/notifications/count` → `{open}` for the top menu
- `POST /api/latest/fleet/custom/notifications/{id}/done` (policy write access: admin, maintainer)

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

## Feature: passwords ("Change password" in the host's Actions dropdown)

Windows only for now (macOS needs its own script and a Mac to test it on). IT picks one of
the device's local accounts (from Fleet's inventory, `host_users`; Windows' own accounts
such as Guest are left out) and whether the user must choose a new password at the next
sign-in (a tick box, on by default). The password field below the account is optional:
left empty, the device gives the account a new, random password, which IT then reads in
the dialog; filled in, the device sets exactly what IT typed (see "A typed password" below).
A second tick box, off by default, has the device sign the account out right after the
change (see "Signing the account out" below).

The password is a secret, and Fleet stores the text and output of every script, so:

- It is made ON THE DEVICE by the built-in script
  (`server/service/custom_scripts/change-password.ps1`), never by the server or browser.
- The script prints it only encrypted to the escrow certificate (the key pair of the
  recovery keys). On the device it is only handled by .NET calls and handed to Windows as
  a `SecureString`: nothing a PowerShell log could record.
- The account name is the only free text that goes into the script, and it goes in
  base64-encoded (and must be one of the accounts the device reported).
- Our table keeps the ciphertext for 24 hours (`customPasswordKeepFor`), so IT can read
  the password in the dialog, then drops it; it is also dropped when a newer password for
  the same account arrives. Every reading is counted and logged. Fleet's own
  `host_script_results` keeps the ciphertext like any script output; it only opens with
  the escrow private key.
- A ciphertext is only accepted from the run that was queued for it: the run's one-time
  value must be inside the encrypted part (as for recovery keys).

**A typed password** travels the other way, from Fleet to the device, and must not be
readable on the way either. Fleet keeps and shows the text of every script, and on the
device Windows may write a script's text to its PowerShell log, which ordinary users can
read. So:

- The server seals the password for that one device and run: AES-256-CBC + HMAC-SHA256,
  with keys made from the device's agent key (`hosts.orbit_node_key`; on the device the
  file `secret-orbit-node-key.txt`, which only SYSTEM and administrators can read) and the
  run's one-time value (`customSealForDevice`; the device side is `Open-Sealed` in the
  script). What arrives in the script text is of no use to a standard user on the device,
  and does not open on a device that was enrolled afresh in the meantime. Before it opens
  anything, the script checks on the device that ordinary users really cannot read the
  agent's key file, and stops if they can.
- The sealed password is not in the stored script. It is put into one of Fleet's own
  secret variables (`CUSTOM_PW_<one-time value>`, a free core feature; Fleet encrypts the
  value with `FLEET_SERVER_PRIVATE_KEY`), and the script only names it
  (`$FLEET_SECRET_CUSTOM_PW_...`). Fleet's core fills it in when the device fetches the
  script (`GetHostScript`). Without the server's private key a typed password is refused.
- The variable is deleted as soon as the run has ended (result handler), and by the
  once-a-minute sweep (`customPasswordsSweep`) for everything else: runs that ended
  without a result (canceled in Fleet), requests that were never queued, variables no
  request remembers (the server stopped in the middle). Before a variable goes while a
  script that names it could still be in Fleet's queue, that script is canceled: a script
  naming a variable Fleet no longer has can never be fetched and would hold up every
  later script of the device. If Fleet refuses to delete a variable because a saved script
  or profile names it, its value is replaced by `-` instead. A typed password that the
  device has not fetched within 24 hours is withdrawn (its run is canceled), unless the
  device is talking to Fleet at that moment. While a request waits, the variable shows by
  name under Controls → Variables: leave it alone, it goes by itself.
- In the browser the field is not a password field (the browser would offer to save or
  suggest passwords); it is a text field shown as dots by a style, with a "show" button.
- What this does NOT protect against: someone who has BOTH a copy of Fleet's database
  (the agent keys are in it, and in every SQL backup) AND the sealed password from the
  device's PowerShell log, or who uses a stolen agent key to fetch the script in the
  device's place. Either alone is not enough. Closing that needs a key pair made on the
  device, whose private half Fleet never sees: not built (it adds a preparation run per
  device). Until then: a different typed password per device, and for accounts that
  matter on many devices (IT's admin) the random password, which never travels this way.
- Nothing comes back and nothing is kept: the script prints `FLEET-PASSWORD-SET v1`, the
  request shows as "done", and there is no password to read in Fleet afterwards.
- Checked before sending: 1 to 127 characters, no line breaks, tabs or invisible
  characters, no space at the beginning or end. Whether Windows accepts it (length and complexity rules of the
  device) is for the device to say; its refusal is shown in the dialog. One try, no other
  password is set in its place.

What the script does on the device, in order: looks the account up by exact name (local
accounts only), encrypts the new password (or opens the typed one), sets it
(`Set-LocalUser`; for a random password up to three if Windows refuses one), then, if
asked, sets "must change at next sign-in"
through the account's directory entry (and last of all, if asked, signs the account out). Windows ignores that for an account whose password
never expires (which is how Windows setup creates accounts), so in that case the script
switches "Password never expires" off and says so in a remark that the dialog shows. From
then on the device's own password age rule applies to that account.

**Signing the account out** ("Sign the account out right after the change", off by
default, never remembered from one change to the next): so that IT does not have to wait
for the person to sign out before the new password is needed. Windows closes that
session; what was open and not saved in it is lost, and the dialog says so.

- It is the last thing the script does, and only after the password is set and everything
  Fleet needs is printed. Whatever goes wrong there, the change stands, the password
  reaches Fleet and the run ends with exit code 0. A change that failed signs nobody out.
- The script is told by a line the server puts above it (`$SignOut = $true`); a script
  with nothing above it signs nobody out.
- Who is signed in comes from Windows' session manager (`WTSEnumerateSessionsW` and
  `WTSQuerySessionInformationW`, compiled on the device with `Add-Type`; that part only
  reads). A session is the account's when it belongs to a local account of this computer
  (`<computer name>\<name>`) whose SID is the account's (`Select-AccountSessions`): by
  SID, not by name, because a session keeps the name its account had when it signed in.
  All of the account's sessions are signed out, also one left behind by "switch user" or
  Remote Desktop. Never session 0 (the services' own) and never the session the script
  itself runs in. Sessions of other accounts, and of accounts that are not local, are not
  touched.
- "Could not tell" is never taken for "not signed in": a session Windows will not name,
  or a local name that is no account's any more (it may be this account's old name),
  ends in "could not be signed out" unless a session of the account was found.
- Signing out is `WTSLogoffSession` without waiting; the script then looks again once a
  second for up to 20 seconds (`$SignOutWaitSeconds`) to be able to say that it is done.
- The device says what came of it in one keyword, `signout: done | not_signed_in |
  started | failed`, and only when it was asked for does the server read it
  (`customParseSignOut`; anything else, or nothing, is `unknown`). It is kept in
  `sign_out_result`. The words are the server's: "signed out" and "was not signed in"
  go into the dialog's sentence and the "Password changed" record; `started` (Windows
  was told and had not finished), `failed` and `unknown` become a remark in the yellow
  box (`customPasswordSignOutRemarks`), with what to do: sign the account out on the
  device, or restart it.
- Tests never sign anyone out (it would be the person running them): the two functions
  that touch sessions are replaced by a stand-in (`$SessionProvider`), on a test run the
  real ones refuse before loading anything of Windows (`$env:FLEET_CUSTOM_TEST_RUN`), and
  the test harness refuses to load calls into Windows at all. Run for real, read-only: the
  session list and the SID matching, with the test's own account
  (`TestCustomChangePasswordScriptReadsSessions`, `...TellsSessionsBySID`).
- NOT verified, and only verifiable on a real PC with someone signed in: the sign-out
  itself as SYSTEM, and the session list as SYSTEM sees it.

One change at a time per device (a MySQL named lock per device around "is one under way?"
and "queue one"; a result that has arrived but is not dealt with yet still counts as under
way). Only the newest password of an account can ever be read: an older result that turns
up late is noted, not kept. Runs are ordinary Fleet script runs started by the user (they
show in the host's activity, can be canceled there, and are listed under Notifications →
Automatic runs). A change that worked leaves a "Password changed" record on the
Notifications page, and every reading a "Password shown" record plus a row in
`custom_password_views`.

The script's remarks about a change ("Password never expires" was switched off, the
account is disabled, ...) reach the server as keywords (`note: never_expires_off`); the
sentences shown are the server's (`customPasswordRemarks`), so a device cannot put text of
its own on a page that everyone sees.

Known, and left as it is: with the tick box on, Windows also refuses a Remote Desktop
sign-in with Network Level Authentication until the password was changed at the device;
"Password never expires" is not put back afterwards (Windows' password age rule, 42 days
unless changed, then applies to the account), so think twice before ticking the box for
an account that services, scheduled tasks or IT's own admin sign-ins depend on.

Our files:

- `server/service/custom_passwords.go` — endpoints, sealing a typed password, what is read from the script's result, expiry and clean-up (`attachCustomPasswordRoutes`, the tables, the added columns and the loop step `customPasswordsSweep` are called from `custom.go`; the result handler `customPasswordsOnScriptResult` from `customScriptRunHandle`)
- `server/service/custom_scripts/change-password.ps1` — the device script
- `server/service/custom_passwords_test.go` — accounts, script text, output parsing, statuses, and the script itself in real Windows PowerShell against pretend accounts and pretend sessions (skipped where there is no `powershell.exe`)
- `server/service/custom_passwords_mysql_test.go` — the whole flow against a real database
- `frontend/custom/ChangePassword/` — dialog, API client, styles, Jest tests

No hook of its own: the dropdown entry and the dialog use the hooks of `hostactions`
(`addHostQuickActions`, `withHostQuickActions`, `<HostQuickActions>`), in
`frontend/custom/HostActions/HostQuickActions.tsx`.

Custom tables: `custom_password_changes (id, host_id, username, force_change, nonce UNIQUE, user_id, user_email, requested_at, cms BLOB NULL, note, stored_at, expires_at, removed_at, views, last_viewed_at, last_viewed_by, notified_at, typed, secret_id, sign_out, sign_out_result)` (`typed` and `secret_id`, the Fleet secret variable of a typed password while its run lasts, and later `sign_out` and `sign_out_result`, were added after the table first went out: `customCoreEnsureColumns` in `custom.go` adds columns an existing table lacks, since `CREATE TABLE IF NOT EXISTS` does not) and `custom_password_views (id, change_id, host_id, username, user_id, user_email, viewed_at)`. A request's script run is found in `custom_script_runs` by the one-time value they share.

Custom endpoints (host write AND script-run rights: admins and maintainers):

- `GET /api/latest/fleet/custom/hosts/{id}/password` → `{host_id, supported, configured, accounts[], latest, keep_hours}`; `latest.status` is `pending`, `ready` (a password the device made can be read), `done` (a typed password was set), `expired`, `failed` or `canceled`; `latest.typed` says which kind; `latest.sign_out` whether the account was to be signed out, and `latest.sign_out_result` what came of it (`done`, `not_signed_in`, `started`, `failed`, `unknown`; empty until the device has answered)
- `POST /api/latest/fleet/custom/hosts/{id}/password` `{username, force_change, password, sign_out}` → queues the change (409 while one is on its way); `password` is optional, empty means "the device makes one"; `sign_out` is optional, left out means no
- `POST /api/latest/fleet/custom/hosts/{id}/password/reveal` `{change_id}` → `{username, password}`; recorded first

## Feature: erase ("Erase device" in the host's Actions dropdown)

Windows only for now, and for global admins only (the other actions are for admins and
maintainers; this is the one that destroys what is on a device). The admin types the
device's name, as Fleet shows it, to confirm; the server checks it too.

How: a built-in script (`server/service/custom_scripts/erase-device.ps1`), queued like our
other scripts. NOT Fleet's MDM command for it: Fleet's free core refuses commands to the
RemoteWipe node ("Wipe command is available in Fleet Premium only", `SyncMLCmd.IsPremium`),
and the user chose the script route, which touches no such check, works on a device whose
MDM was removed, and can say why a device cannot be erased. On the device the script:

1. checks that Windows can erase it: the Windows Recovery Environment must be on (it is
   what does the erasing; `reagentc /enable` is tried if it is off), no other built-in
   drive may be locked by BitLocker or unreadable, the system drive must have 10 GB free
   (`$MinFreeGB`; Windows puts its new copy together there while the old one is still
   there; when Windows will not say how much is free, that is not a reason to refuse), and
   Windows must offer its remote wipe to a local program (the MDM bridge class
   `MDM_RemoteWipe`). If something is in the way, nothing is changed and the reason is the
   script's result;
2. registers a one-time scheduled task (SYSTEM, also on battery, "as soon as possible" if
   the device is off at that minute) that calls Windows' own remote wipe, the ORDINARY
   kind (`doWipeMethod`), one minute later, and reports "accepted". The minute is there so
   that the agent can still report.

**Never the protected wipe** (`doWipeProtectedMethod`), which the first version used. It
has no way back when Windows cannot finish, and on PCs that have the manufacturer's own
recovery partitions after Windows' (HP Sure Recover: `SR_AED`, `SR_IMAGE`; our ProBook 440
G11s have them) it left the device unable to start: PC-1 on 2026-12-03, reproduced in a
Hyper-V VM on 2026-12-04, where the ordinary wipe on the same layout went through and left
every partition intact (notes in `CLAUDE.md`; test tool `custom/tools/vm-wipe-test.ps1`).
A test asserts that the task's command names `doWipeMethod` and nothing "Protected".

**Deliberately not checked** (the user's decision, 2026-12-04): battery, a pending restart,
pending updates. An erase is asked for when it no longer matters what is on the device; if
it fails half-way, Windows is installed from a USB stick. Low free space is the one
refusal of that kind that stayed.

The wipe removes the agent too, so nothing ever reports that it finished. The host record
is kept (do not delete the host): when the device is set up again and the agent installed,
enrolment matches on the hardware UUID and it is the same record, with its display name,
"Used by" and group. Its clean Windows has no note from the BitLocker confirm script, so
"Recovery key is stored in Fleet" fails, the built-in BitLocker script runs by itself, and
the new key takes the old one's place (`TestCustomEraseThenBitLockerMySQL`). Until then the
old key stays on the card, with a note that an erase was accepted after it was stored: if
the erase did not go through, the key still fits.

Before any of that the script checks that this is still the device, and the Windows, the
erase was asked for. Every request gets its own copy of the script with three values in it:
the request's one-time value (`$RequestId`), its time (`$RequestedAt`), and the SHA-256 of
the agent's enrolment key at the time of the request (`$AgentKeyHash`, the same fingerprint
the BitLocker note uses: `customEnrollmentFingerprint`). The script compares that with the
key file on the device (`C:\Program Files\Orbit\secret-orbit-node-key.txt`): an agent that
was enrolled anew, or any other device, is not erased. A Windows that was installed (or
upgraded) after the request's time is not erased either. The text as it lies in the
repository has none of the three and refuses to run ("run by Fleet, not by hand"). Checks
that only look come first; the Recovery Environment is switched on last, so that a refusal
has changed nothing.

The scheduled task carries the request's reference in its description ("Fleet erase
<request id>"), and the first thing the script does is look for it. The agent runs a script
again when its answer did not reach Fleet: a second run for the same request finds its task
and answers "accepted" again, without setting anything up twice. A task left by an OLDER
request (its answer never reached Fleet, and the erase was asked for again) is taken away
before any check that can refuse, and the output says so (`older_erase: called off`): the
newest request is the one that counts, and if it ends without starting an erase the older
one must not start one behind it. After registering, the script judges by what is on the
device, not by what the command said.

The script gives one of three answers, and Fleet goes by nothing else:

- `FLEET-ERASE-STARTED v1` (exit 0): this request's task was read back from Windows' list.
- `FLEET-ERASE-NOT-STARTED v1` after the `ERROR:` line: the script has seen for itself that
  no task that starts an erase is on the device, its own or an older one.
- neither: not known (the agent stopped the script at its time limit, the task list could
  not be read, a task could not be taken away). "Could not look" is never taken for "none":
  only Windows' own "there is no task of that name" counts as none (a command that cannot
  be loaded is reported in the same error category).

`reagentc.exe` is called by its full path in `System32`, inside a function where errors do
not stop the script: Windows PowerShell 5.1 makes an error of anything a program writes to
its error stream, which would otherwise end the script half-way.

What Fleet says about an erase must be certain. Rules, all in `custom_erase.go`:

- **Picked up or withdrawn, never both.** Fleet keeps no record of a device fetching a
  script, so we keep one (`custom_erases.fetched_at`, set by `customEraseOnScriptFetch`
  through the `customOnScriptFetch` hook, which recognises the script by its `$RequestId`).
  Withdrawing (`POST .../erase/cancel`) and picking up are decided by the same row: a
  withdrawal only succeeds while `fetched_at` is empty, and then the script is never handed
  over, also not to a device that already knew of it; once the device has it, withdrawing
  is refused ("Too late"). If the fetch cannot be recorded, the script is not handed over
  (the device asks again). The same holds while our code is not running at all
  (`customCoreReady` false): the hook recognises an erase by its text and hands none out;
  every other script passes.
- **"Nothing was erased" has one rule** (`resolve`): the request is withdrawn
  (`canceled_at`) AND was never fetched. "Did not go through" (`failed`) needs the device's
  own refusal on record (`refused_at`): the NOT-STARTED line, or an exit code that says the
  agent never ran the script (`fleet.ExitCodeScriptsDisabled`,
  `fleet.ExitCodeFleetVarResolutionFailed`). Never because something is missing.
- **An answer that says neither is "not confirmed"** (status `unclear`, marker "Erase not
  confirmed", needs-attention notification `erase_unclear`): exit -1, an error without the
  NOT-STARTED line, both lines at once, or a script that was picked up and then canceled in
  Fleet's activity list. The words say that the device may be erasing itself. Asking again
  is allowed and does NOT settle that entry (the older task may fire before the new request
  reaches the device); it is settled when the device says something certain: that it is
  erasing itself, or the NOT-STARTED line (which the script only prints after taking an
  older task away). A script that never ran settles nothing. A later unclear answer takes
  the entry's place.
- **A request is live** until it is accepted, withdrawn, or its script run is closed
  (answered, or canceled in Fleet); while one is live no second one is taken for the
  device. A closed request's script is never handed out again: the fetch hook refuses it
  and takes it out of the device's queue (`customEraseRefuse`; the agent does not go on to
  the scripts behind one it cannot fetch), also when Fleet read the script from a database
  copy that lags behind, and also when its result is already in (stock Fleet hands a
  script out again after it was answered).
- **Telling IT is not lost.** `customEraseOnScriptResult` writes down what the device said
  first (`accepted_at` / `refused_at`, and `canceled_at` for a run canceled in Fleet) and
  repeats what follows from it until it has been done once (`told_at`). The catch-up in
  `custom_scripts.go` gives up on a result it cannot follow up after an hour, except for an
  erase. The sweep's steps run independently (one failing step or device does not stop the
  rest), and the "not erased" follow-up tells IT before it writes the verdict down.
- **A request whose script run was never written down is not lost.** `customQueueScript`
  puts the script in Fleet's queue and then records the run; if the server stops in between,
  the script is deliverable and nothing of ours knows its execution. Such a request stays
  "pending" and can be withdrawn (the script is found in Fleet's queue by the `$RequestId`
  in its text, `customEraseFindExecution`). The record is made up (`customEraseAdopt`) by
  the sweep, or at the latest when the device fetches the script, so its answer is read
  like any other. A request holds the device's lock until its run is on record; the record
  is only made up, or the request given up on, when that lock is free
  (`customEraseRequestInFlight`). If the script is in no queue two minutes after the
  request, the request is withdrawn as "could not be queued" and IT is told.
- **Canceled in Fleet's own activity list before pick-up** becomes a withdrawal on record
  too (`customErasesCanceledInFleet`, `canceled_by = "Fleet's activity list"`).
- **An answer counts, canceled or not.** A maintainer can cancel our script in Fleet's own
  activity list, and Fleet cannot know that the device has it already. So for this script
  (and only this one) a result that arrives for a canceled run is still read
  (`customScriptRunFinished(..., canceled)`, the catch-up, and `customErasesLateResults`
  for an answer nobody told us about). A device that accepted such an erase raises the
  needs-attention notification "Erase could not be stopped".
- **An erase is for one agent enrolment** (`custom_erases.agent_key_sha256`), in three
  layers. (1) `customErasesOnEnroll` (called at the top of `customGroupsOnEnroll`, so
  through the two enrolment hooks of `groups`; no new hook line) withdraws an erase that is
  still waiting when its device's agent enrolls afresh: the device was set up again, and
  the request is from before that. Only a changed agent key counts (osquery asking for a
  new key of its own goes through the same hook and changes nothing). (2) The fetch hook
  compares the host's agent key with the request's and withdraws instead of handing over
  if they differ, so a missed enrolment hook changes nothing. (3) The script compares on
  the device. Never picked up: "Erase did not happen", ask again. Picked up and never
  answered: most likely it was erased; that is the record "Erase not confirmed".
- **One script per request.** A copy of a request's script queued by hand for the same
  device is not handed out (the request's own execution is the only one); on any other
  device it is no request of ours, Fleet hands it out, and it refuses to run there.
- **"Not erased" needs two sightings.** `customErasesSweep` (once a minute): the device
  enrolled again after accepting (`hosts.last_enrolled_at`, which Fleet sets when osquery
  enrolls): "returned". It is seen a quarter of an hour after accepting (`seen_again_at`)
  AND goes on being seen twenty minutes after that: "still there", which raises "Erase did
  not happen". One sighting is not enough (a device that slept through the minute wakes,
  reports, and only then erases itself), and a later fresh enrolment turns "still there"
  into "returned". The time of acceptance is the time Fleet got the answer
  (`host_script_results.updated_at`).
- **"Returned" is known the moment the device enrolls.** The status endpoint works it out
  when asked (`customLatestErase` reads `hosts.last_enrolled_at`), so the marker next to
  the host's name is gone at once; the sweep only writes it down. Both go by the same
  rule, so they cannot disagree. Tested with Fleet's own enrolment (`EnrollOrbit`, then
  `EnrollOsquery`, on the same hardware UUID), not with a moved date
  (`TestCustomEraseAfterwardsMySQL`).
- **"Still there" says what Fleet saw, not why.** The same agent enrolment reporting on is
  what a device that was not erased looks like, and equally one that was put back as it
  was: a backup image, a virtual machine's checkpoint (the lab VM on 2026-12-04, which is
  how this was found). Fleet cannot tell the two apart, and the texts say so.
- **Dismiss.** For "still there" only, a global admin can settle it without erasing again
  (`POST .../erase/dismiss`): outcome `dismissed`, the marker goes, the open "Erase did
  not happen" entry is closed in that admin's name, and a record "Erase dismissed" is
  left. Nothing is done on the device. Not offered while an erase may still be under way
  (pending, picked up, accepted without a verdict, unclear). A fresh enrolment afterwards
  still counts as "returned".
- **One request at a time per device** (MySQL named lock `custom_erase_<host id>`, as for
  passwords), and the request is on record before the script is queued.

A refusal by the device raises "Erase did not happen" too, because whoever asked may have
closed the window long ago (an offline device erases itself, or refuses, whenever it next
connects); if the script called off an older request's task on the way, the entry says so.
Asking again settles the open entry of an earlier erase that certainly did not go through;
what happens to the new request is told afresh. The marker next to the host's name: "Erase
pending" (click to withdraw), "Erase picked up", "Erase accepted", "Erase did not go
through" (click to erase again or dismiss), "Erase not confirmed".

"Admins only" is about who gets the button, not a wall around the device: in stock Fleet a
maintainer can run any script on a device (so could write one that erases it) and can
cancel a queued script in the device's activity.

The tests run the script in real Windows PowerShell with everything it would do replaced
by stand-ins. Three things keep a test run off the machine it runs on: the harness refuses
in a shell with administrator rights (the test is then skipped), Windows' own task commands
are replaced by ones that only fail, and the script refuses to register its task when
`FLEET_CUSTOM_TEST_RUN` is set, which the harness always does. The script's test seams are
parameters, not variables, so nothing a PowerShell profile on a device defines can stand in
for them (the agent runs scripts without `-NoProfile`). Only the three things done to
Windows' task list are replaced (read the task's note, add, remove); what the script makes
of their answers is the same code in a test and on a device. Two of the script's own
functions are also run for real: `Invoke-Reagentc` against a stand-in program that writes to
its error stream (`TestCustomEraseScriptCallsReagentc`), and `Get-EraseTaskNote` against
Windows' real task list, read only, for a task name that does not exist
(`TestCustomEraseScriptLooksForItsTask`).

Do not roll back to an image without the `GetHostScript` hook while an erase is waiting:
that Fleet would hand the script out without recording it, and "withdrawn" would mean
nothing. (The script's own checks on the device still hold.)

Our files:

- `server/service/custom_erase.go` — endpoints, the fetch record, what is read from the script's result, fresh enrolments, the sweep (`attachCustomEraseRoutes`, the table and the loop step `customErasesSweep` are called from `custom.go`; `customEraseOnScriptResult` from `customScriptRunHandle`; `customEraseOnScriptFetch` from `customOnScriptFetch`; `customErasesOnEnroll` from `customGroupsOnEnroll`)
- `server/service/custom_scripts/erase-device.ps1` — the device script
- `server/service/custom_erase_test.go`, `custom_erase_mysql_test.go` — statuses, the script in PowerShell, the whole flow against a real database (`TestCustomEraseMySQL`), everything that must never happen behind one's back (`TestCustomEraseNeverBehindOnesBackMySQL`), what holds when something was cut off or missed (`TestCustomEraseCutOffMySQL`), what each kind of answer leads to (`TestCustomEraseAnswersMySQL`), what is said of a device afterwards and Dismiss (`TestCustomEraseAfterwardsMySQL`), the BitLocker key after an erase
- `frontend/custom/EraseDevice/` — dialog, the marker next to the host's name, the note for the key card, API client, styles, Jest tests

One hook, shared and listed under Core: `customOnScriptFetch` in `orbit.go` (`GetHostScript`),
tested in `custom_recovery_keys_test.go` beside the result hook. The dropdown entry, the
dialog and the marker use the hooks of `hostactions`, whose first hook line now also passes
`isGlobalAdmin` (see there). The note under a BitLocker key is in our own
`RecoveryKeyCard.tsx`.

One of the script's read-only functions more is run for real in the tests:
`Get-SystemDriveFreeBytes` against the test machine's own system drive, and against a
drive letter with nothing behind it, which must give "not known" and not zero
(`TestCustomEraseScriptReadsFreeSpace`).

Custom table: `custom_erases (id, host_id, host_name, nonce UNIQUE, agent_key_sha256, user_id, user_email, requested_at, canceled_at, canceled_by, fetched_at, accepted_at, refused_at, told_at, seen_again_at, outcome, outcome_at)`. A request's script run is found in `custom_script_runs` by the one-time value they share.

Notification types: `erase_requested`, `erase_started`, `erase_unconfirmed`, `erase_dismissed` (records); `erase_failed`, `erase_not_stopped`, `erase_unclear` (need attention).

Custom endpoints:

- `GET /api/latest/fleet/custom/hosts/{id}/erase` → `{host_id, supported, can_erase, name, serial, latest}`; `latest.status` is `pending`, `accepted`, `failed`, `canceled` or `unclear`, with `picked_up_at`, `can_withdraw` and the server's own words in `detail`; `latest.outcome` is `returned`, `still_there` or `dismissed` once it can be told (whoever may see the host)
- `POST /api/latest/fleet/custom/hosts/{id}/erase` `{confirm}` → queues the erase; `confirm` must be the device's name (global admins; 409 while one is on its way)
- `POST /api/latest/fleet/custom/hosts/{id}/erase/cancel` → withdraws an erase the device has not picked up; 409 "Too late" once it has (global admins)
- `POST /api/latest/fleet/custom/hosts/{id}/erase/dismiss` → settles an accepted erase that is "still there" without asking for another; 409 in any other state (global admins)

## Feature: lock ("Lock device" in the host's Actions dropdown)

Windows only for now, and for global admins only, like "Erase device". The admin types the
device's name, as Fleet shows it, to confirm; the server checks it too. The device then
restarts into the BitLocker recovery screen, and only its recovery key (on the device's
page in Fleet) gets it running again. Nothing on the device is removed.

**No new hook in Fleet's files.** The backend goes through the shared entry points in
`custom.go` (routes, tables, the loop's step, `customOnScriptResult`, `customOnScriptFetch`),
the frontend through our own `HostQuickActions.tsx`, `RecoveryKeyCard.tsx` and the
Notifications page.

How: a built-in script (`server/service/custom_scripts/lock-device.ps1`), queued like our
other scripts. NOT Fleet's MDM command for it (Fleet's free core refuses the lock command
unless Premium, and its Windows lock script is in `ee/`). On the device the script:

1. checks that this is still the agent enrolment the lock was asked for (`$AgentKeyHash`,
   as for an erase);
2. checks that the lock can be undone: drive C: is fully encrypted with protection on, no
   new recovery key is on its way to Fleet (`PendingKeyId` in the BitLocker note), the key
   Fleet names (`$KeyId`) is on the drive, and it is really the key Fleet holds: Fleet
   sends a proof (`$KeyProof`, an HMAC-SHA256 of the request's one-time value, keyed with
   the recovery password; `customLockKeyProof`), and the device makes the same from its
   own recovery password. And that the lock would hold: the drive has a TPM key to take
   off, and nothing else that opens it without Fleet's key (a password, a USB key, a
   second recovery key). If anything is in the way, nothing is changed and the reason is
   the script's result;
3. takes the TPM key protectors off the drive (`Remove-BitLockerKeyProtector`; what
   `manage-bde -forcerecovery` does), and judges by what is on the drive afterwards, not by
   what the commands said;
4. restarts the device 30 seconds after the script has ended, so that the agent can still
   report: a one-time scheduled task (`FleetCustomLockRestart`, SYSTEM, also on battery),
   which tells nobody. The task switches BitLocker's protection on again right before it
   restarts (`cmd.exe /c manage-bde.exe -protectors -enable C: & shutdown.exe /r /f /t 0`):
   a drive that something suspended in that half minute would start without asking for
   any key. If no task can be set up, Windows' own countdown (`shutdown.exe /r /f /t 30`),
   which shows its banner. The user's decision (2026-12-07): restart at once, no warning,
   no tick box.

Key protectors are looked through in loops, never piped to `Where-Object`: one of them
holds the recovery password, and what is handed to a PowerShell command can end up in
Windows' event log (module logging). A test asserts it.

It leaves a note in the registry (`HKLM\SOFTWARE\FleetCustom\Lock`: `RequestId`, `LockedAt`,
`KeyId`, `RestartAttempts`, later `LiftedRequestId`).

**The one thing that must never happen is a device locked with a key Fleet cannot show.**
So, on the server (`customLockKey`): a lock is only asked for when Fleet holds exactly one
key for the device, the device has confirmed it, no BitLocker script is on its way, and
this server can open the key at that moment. The same is checked again when the device
first fetches the script (it may have been offline for weeks; the server may have been
started without its escrow key since): if it no longer holds, the lock is withdrawn and
IT is told. On the device: step 2. And while a lock is live (on its way, or the device is
or may be locked), nothing of ours changes the key: the key card's buttons are refused
(the card shows "Replace key" switched off with the reason, `isLockLive`; the server's
refusal is what counts), policy automation does not run the built-in BitLocker script on that device, and the
key replacement after an earlier unlock waits. All three queue the BitLocker script
through `customQueueBitLockerUnlessLocked`, under the MySQL lock a lock request takes
(`customLockMutex`), so that of a lock and a key change asked for in the same moment one
sees the other. A lock is also refused while an erase is on its way.

**Unlocking** needs nothing in Fleet: someone reads the key on the device's page and types
it at the device. A second built-in script (`lock-restore.ps1`) is queued two minutes after
the lock and waits in the device's queue until Windows runs again. It goes by the drive
and the note:

- a TPM protector is on the drive: nothing is locked; the note is taken away
  (`FLEET-LOCK-LIFTED v1`, `tpm: was there`);
- none, and the device has NOT restarted since `LockedAt` (the restart did not happen): the
  lock has not taken effect, and is left alone. The restart is set again, at most three
  times (`FLEET-LOCK-WAITING v1`);
- none, and the device has restarted since (or there is no note, or Windows will not say
  when it started): the TPM protector is put back (`Add-BitLockerKeyProtector
  -TpmProtector`), the note and the task are taken away (`FLEET-LOCK-LIFTED v1`,
  `tpm: put back`, and `note: this lock` when the note on the device was this request's).

The BitLocker script got the same rule (`Test-LockedFromFleet` in `bitlocker-escrow.ps1`):
it does not put a TPM protector back on a drive that was locked from Fleet and has not
restarted since. After a lock that really was one is lifted, Fleet replaces the recovery
key by itself (the built-in BitLocker script with "replace", up to 3 attempts 10 minutes
apart), because someone has read the old one. "Really was one": the device said "done",
or the follow-up says `tpm: put back` + `note: this lock` (a device that never got to
say "done" but had taken the TPM key off). When the three attempts did not replace the
key, IT is told ("Key not replaced", needs attention), and the entry closes by itself
when the key is replaced after all ("Replace key" on the card).

What Fleet says about a lock follows the rules of an erase (all in `custom_lock.go`):

- **Picked up or withdrawn, never both** (`custom_locks.fetched_at`, set by
  `customLockOnScriptFetch` through the `customOnScriptFetch` hook, which recognises the
  script by its `$RequestId` and the words `FLEET-LOCK-DONE v1`: no other script of ours
  may contain those words). A withdrawn or answered lock is never handed out, nor one for
  another agent enrolment, nor any while our own code is not running.
- **Only the device's own words count**: `FLEET-LOCK-DONE v1` (exit 0),
  `FLEET-LOCK-NOT-DONE v1` (printed only while it is certain that this request has not
  locked the device: nothing was changed), or neither. Neither is the status `unclear`
  ("Lock not confirmed"): the device may be locked, Fleet says so, the key opens it either
  way, and the follow-up script makes sure. The device's `restart:` word is one of five
  known words; no other text of the device's is shown except the one-line script summary
  (as for an erase: a device could write anything there, but only about itself, and the
  status never goes by it).
- **Picked up and silent** for ten minutes (`customLockNoAnswerAfter`; it most likely
  restarted before it could answer): also `unclear`, and IT is told once
  (`custom_locks.silent_at`, `customLocksSilent`). Nothing else changes: the lock stays
  in the device's queue and is handed out again, so the device says what became of it
  when it next reports (the script's second run answers "done" without restarting the
  device again; had it never run, it locks the device then). To call such a lock off,
  cancel its script in Fleet's activity list.
- **Canceled in Fleet's activity list after the pick-up**, with no answer: `unclear`, IT is
  told, the script is not handed out again, and the follow-up makes sure. A "done" that
  arrives after the follow-up found nothing to do opens the lock again.
- **An answer always counts**, also for a run that was canceled in Fleet's activity list
  (`customScriptAnswerAlwaysCounts`: erase, lock, lock follow-up).
- **A request is never lost half-way**: it is on record before its script is queued, and a
  request without a script run two minutes later is withdrawn and IT is told.
- A second run of the same request (its answer did not reach Fleet) says "done" again and
  only restarts the device again if it has not restarted since.

Not final, unlike an erase, so less is at stake when something is missed: a device that is
locked without Fleet knowing shows the recovery screen, and its key is on its page.

Known and accepted (from the reviews of 2026-12-07):

- Fleet takes "no TPM key, and restarted since the lock" for "someone typed the recovery
  key". Not true if BitLocker was suspended at that restart (an update that suspends it
  in the half minute before the restart is caught by the task; one that does so later,
  on a device whose restart did not happen, is not). To be tightened once it is known
  which event Windows logs for an unlock with the recovery key (check in the test VM).
- The restart is missed if the device goes to sleep or loses power in that half minute
  (the task is not run "as soon as possible after a missed start", on purpose: it would
  come when someone has just typed the key). The follow-up sets it again when the device
  next reports, three times at most; a device that does not report keeps running until
  its next restart, and asks for the key then.
- With Windows' Fast Startup, shutting down and switching on does not count as a restart
  for `LastBootUpTime`; in the rare case "the restart could not be set AND the user shut
  the device down", the recovery key may be asked for twice.
- A device with TPM+PIN has a plain TPM key after it was unlocked (none in our fleet).
- Whoever is an administrator on the device can put the TPM protector back by hand once
  Windows runs (they had to type the key to get there).
- `bitlocker-escrow.ps1` still pipes key protectors to `Where-Object`. Whether module
  logging then writes the recovery password to the event log depends on how Windows
  prints such an object: check once in the test VM with module logging on.

Our files: `server/service/custom_lock.go`, `custom_lock_test.go`,
`custom_lock_mysql_test.go`, `server/service/custom_scripts/lock-device.ps1`,
`lock-restore.ps1`; `frontend/custom/LockDevice/` (dialog, the marker next to the host's
name, the note under the BitLocker key, API client, styles, Jest tests).

Changes in our own older files: `custom.go` (routes, table, loop step, the fetch hook
tells a lock from an erase), `custom_scripts.go` (two built-in scripts, never offered to
policies; the result hook), `custom_notifications.go` (six types), `custom_recovery_keys.go`
and `custom_automation.go` (see above), `bitlocker-escrow.ps1` (see above),
`HostQuickActions.tsx` ("Lock device" before "Erase device", for the same people and
devices; one dialog at a time), `RecoveryKeyCard.tsx`, the Notifications page.

The tests run all three scripts in real Windows PowerShell against a pretend drive
(`TestCustomLockScriptsInPowerShell`). What keeps a test run from locking or restarting the
machine it runs on: every BitLocker and TPM command is a stand-in; the restart and the
clock are script parameters (a variable of the same name cannot take their place); the
harness refuses in a shell with administrator rights; the scripts' own lock for test runs
(`FLEET_CUSTOM_TEST_RUN`) comes before anything that restarts
(`TestCustomLockScriptsNeverRestartInATest`); and the commands that set up a task are
stand-ins that do NOT fail, so that a script which got that far cannot go on to its
fallback, `shutdown.exe` (which needs no administrator rights). Keep it that way.

Custom table: `custom_locks (id, host_id, host_name, nonce UNIQUE, agent_key_sha256, recovery_key_id, user_id, user_email, requested_at, canceled_at, canceled_by, fetched_at, locked_at, refused_at, unclear_at, silent_at, restart, told_at, restore_run_id, restore_attempts, restore_next_at, waiting_at, lifted_at, replace_attempts, replace_tried_at, replace_told_at, key_replaced_at)`. A request's script run is found in `custom_script_runs` by the one-time value they share.

Notification types: `lock_requested`, `lock_done`, `lock_lifted` (records); `lock_failed`, `lock_unclear`, `lock_not_restarted`, `lock_key_kept` (need attention).

Custom endpoints:

- `GET /api/latest/fleet/custom/hosts/{id}/lock` → `{host_id, supported, can_lock, name, serial, key_problem, latest}`; `latest.status` is `pending`, `locked`, `failed`, `canceled` or `unclear`, with `picked_up_at`, `locked_at`, `unlocked_at`, `not_restarted`, `can_withdraw`, `recovery_key_id` and the server's own words in `detail`; `key_problem` (for who may lock) says why the device cannot be locked now (whoever may see the host)
- `POST /api/latest/fleet/custom/hosts/{id}/lock` `{confirm}` → queues the lock; `confirm` must be the device's name (global admins; 409 while one is live or an erase is on its way)
- `POST /api/latest/fleet/custom/hosts/{id}/lock/cancel` → withdraws a lock the device has not picked up; 409 "Too late" once it has (global admins)

## Feature: logs (our own actions in Fleet's activity feed)

What people do through our `/custom/...` endpoints is written to Fleet's own activity feed
(`GET /api/latest/fleet/activities`), next to Fleet's own entries. fleet-console shows the
whole feed as its Logs page (`src/pages/logs/logEntries.ts` there has the sentence for every
kind: a new kind needs one there as well).

`server/service/custom_logs.go`: the kinds (constants `customLog...`; none may be the name
of one of Fleet's own, `TestCustomLogKindsAreOurs`) and the helpers. One call per endpoint,
right before its answer. Rules:

- **Only what signed-in people do.** What Fleet does by itself (a failing policy's script)
  and what a device's user does (an install from the App catalog) stays under Alerts.
- **After the action, and never in its way**: a failed entry is logged by the server and
  the action still counts. Not cut off by a dropped connection.
- **No entry when nothing changed** (the same name saved again, a device already in the group),
  where the console can ask for it; a switch set again to what it was by a direct API call is one.
- **No secret, ever**: not a password, recovery key, enroll secret or token. Looking at a
  key is an entry, the key is not in it.
- Devices are named as they are called today (the overlay for `host_display_name`).
- The entries are in the feed only, not on a device's own activity list in Fleet's dashboard.

| File | Hook | Purpose |
|------|------|---------|
| `server/service/hosts.go` (`putHostDeviceMappingEndpoint`) | `customLogUsedBySetting(ctx, svc, req.ID, req.Source, req.Email) // CUSTOM: logs` | Setting the "Used by" email goes through Fleet's endpoint, which writes no entry itself |
| `server/service/activities.go` (`cancelHostUpcomingActivityEndpoint`) | `err := customCancelHostActivity(ctx, svc, req.HostID, req.ActivityID) // CUSTOM: logs` | Who had asked for a run that is canceled (below) |

### Who had asked for a canceled run

Fleet writes "ran" only when a script has finished; of a canceled run it keeps the script's
name and who canceled it. `server/service/custom_canceled_runs.go` reads the run right before
Fleet's own cancel (which stays as it is, also when our note fails), ties it to the entry
Fleet then writes, and the activity overlay adds it to that entry when it is listed:
`details.started = {execution_id, name, email, by_fleet, policy_name, logged, at}`. `logged`
means the feed has an entry of the asking already (a run on several devices, a restart). The
console makes the second line of Logs from it ("Asked the device to run ...", kind
`requested_script_run`, which exists only in the console) and names the person on the
device's page. When Fleet's clean-up has deleted the entry, the next cancel deletes our note. Runs canceled before this was in the server have no `started`.

Custom table: `custom_canceled_runs (activity_id, host_id, execution_id, script_name, started_by_name, started_by_email, by_fleet, policy_name, logged, asked_at)`.

Tests: `custom_logs_mysql_test.go`, `custom_canceled_runs_mysql_test.go` (once through
Fleet's own services). No endpoint. Fleet's own clean-up of old activities (Settings, Advanced) removes ours with the rest.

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
| same file | `addHostQuickActions(options, hostPlatform, isGlobalAdmin); // CUSTOM: hostactions` (right after `generateHostActionOptions({...});`, before the groups line) | Adds the entries: Restart, Shut down, and on Windows "Change password" and, for admins (`isGlobalAdmin`), "Lock device" and "Erase device" |
| same file | `onChange={withHostGroupAction(withHostQuickActions(onSelect))} // CUSTOM: groups, hostactions` (shared with groups) | Our entries open our dialog; every other one goes on to Fleet |
| `frontend/pages/hosts/details/cards/HostHeader/HostHeader.tsx` | `// CUSTOM: hostactions` + `import { HostQuickActions } from "custom/HostActions";` | Import |
| same file | `{/* CUSTOM: hostactions */}` + `<HostQuickActions host={summaryData} deviceUser={deviceUser} />` (after `<HostGroupPicker`) | Holds the confirmation dialog |

Custom API endpoint: `POST /api/latest/fleet/custom/hosts/{id}/actions/{restart|shutdown}`
(needs the right to run scripts on the host: admin, maintainer). No custom table of its own;
since 2026-12-23 each run gets a row in `custom_script_runs` too
(`customRecordHostActionRun`, `builtin:restart` / `builtin:shutdown`), so that the lists of
runs show "Restart" instead of a script without a name. Its result raises no alert.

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

A host is in at most one group (assigned by hand). Which hosts a policy is for (and, by the
same rule, which an app of the App catalog is offered to):

- nothing picked: every host, in a group or not;
- otherwise the hosts of the picked groups. "Devices with no group" is one of the choices,
  kept as **group 0** (`customNoGroupID`; real IDs start at 1) in `custom_group_policies` and
  `custom_app_groups`. It has no page, no name of its own to change and cannot be deleted.
  A group made later is not picked by itself.

The rule is written down twice, as SQL: `customGroupPolicyScopeSQL` (datastore, for the two
hooks) and `customGroupsPolicyAppliesSQL` (service: the clean-up of stored results, "Check not
answering"). The policy's own platform setting still applies, so one group can hold Macs and
PCs. Built on our own tables: Fleet's label targeting for policies (Premium) is NOT switched on.
Fleet's own dashboard (`frontend/custom/Groups`, no longer changed) does not know group 0: it
shows "All devices" for a policy that is only for devices with no group.

Our files:

- `server/service/custom_groups.go` — tables, endpoints, clean-up of stored policy results
- `server/datastore/mysql/custom_groups.go` — the SQL our hooks add (policy scope, `group:` search)
- `server/fleet/custom.go` — `CustomGroupsReady` switch (off until all three tables exist)
- `server/service/custom_groups_test.go`, `custom_groups_mysql_test.go`, `custom_groups_none_mysql_test.go`, `server/datastore/mysql/custom_groups_test.go` — tests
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
- `custom_group_policies (policy_id, group_id, created_at)` — PK on both; group 0 = devices with no group
- `custom_group_state (id, version, swept_version, changed_at)` — one row: when assignments last changed, and whether the clean-up of stored policy results has run since (it runs 15 minutes after the last change)
- `custom_group_enroll_secrets (group_id PK, secret_sha256 UNIQUE, updated_at)` — the enroll secret that puts new devices in a group. Holds the SHA-256 of the secret, never the secret; the link follows the secret's value, so editing or deleting the secret in Fleet ends it

Reads (read-only) Fleet's `hosts`, `policies`, `policy_membership` and `enroll_secrets`. Stored policy results
are only removed through Fleet's own datastore methods (`ClearHostPolicyMembershipForPolicies`),
and only after the assignments have settled.

Custom API endpoints (read: anyone who can list hosts; write: admin, maintainer):

- `GET /api/latest/fleet/custom/groups`, `POST .../groups` `{name, description}`
- `GET|PATCH|DELETE .../groups/{id}` (delete is refused with 409 while the group has policies, or while a catalog app is offered to it alone)
- `PUT .../groups/{id}/policies` `{policy_ids}` (replaces the set)
- `PUT .../custom/policies/{id}/groups` `{group_ids}` (replaces the set, may hold 0; empty = every device). In one step on purpose: group by group, the policy would for a moment be for every device
- `POST .../groups/{id}/hosts` `{host_ids}` (adds or moves hosts)
- `GET|PUT .../custom/hosts/{id}/group` `{group_id}` (`null` = no group)
- `GET .../groups/assignments` → `{host_groups, policy_groups}` for the columns
- `GET .../groups/enroll_secrets` → Fleet's global enroll secrets with the group each leads to. Returns the secrets, so it needs Fleet's own permission to read enroll secrets (admin, maintainer)
- `PUT .../groups/{id}/enroll_secret` `{secret_id}` (the `id` from the list; `null` removes it; 409 if another group uses that secret)

## Feature: builtinpolicies (policies that come with the server)

A fixed catalog of policies, written in Go (`customBuiltinSets`), in sets. One switch per
set, on the page Policies → "Built-in policies" (`/policies/built-in`). Nothing in the
catalog can be changed from the web interface or the API: no add, edit or delete. Today
there is one set, "BitLocker", with "BitLocker is on (C:)" and "Recovery key is stored in
Fleet (C:)" (they used to be `custom/bitlocker/bitlocker-policies.yml`, applied by hand).

Rules:

- A set that is on has its policies as ORDINARY global policies in Fleet, made through
  Fleet's own datastore methods. So they show on the Policies page, in a group's policy
  tick-list, on the device's page, in notifications, like any policy. Our table
  `custom_builtin_policies` ties each one (`policy_key`) to its `policy_id`.
- They cannot be edited or deleted: Fleet's own modify, delete and apply-specs calls
  refuse them (409, with where to turn them off). A delete of several policies leaves the
  built-in ones out and deletes the rest; a delete of built-in ones only is refused. In
  the web interface they carry a "Built-in" tag, have no checkbox in the Policies table
  and no "Edit policy" button.
- Once a minute (`customBuiltinPoliciesSweep`) every set that is on is put back as
  written: a policy changed behind our back gets its name, query, description,
  resolution and platform back; one that was deleted is made again. Results are kept
  when the query only differs in spaces and line breaks.
- Turning a set ON when a global policy with the same name exists (added by hand before
  this feature, like the lab's) takes that policy over: same policy, same results, same
  groups, and its "On failure" setting is left alone.
- "On failure" is NOT locked: it is set once, when the policy is first made (BitLocker:
  run the built-in BitLocker script, 1 attempt, then notify; judged again after 1 day /
  1 hour), and can be changed afterwards in the usual dialog. Groups too.
- Turning a set OFF deletes its policies from Fleet, with their results and their group
  ticks; their "On failure" settings go with policy automation's own clean-up. Nothing
  is done on devices. Our tie to a policy is deleted LAST, so a turning-off (or -on) that
  was cut off is finished by the pass every minute.
- Names are compared the way MySQL compares them in Fleet's `policies` table (case,
  accents and spaces at the end do not make another name), both for taking a policy over
  and for refusing a policy file. On again = new policies: in no group (so they apply to every
  device), results as devices report.
- Who: everyone who can see policies sees the page; whoever may write policies in Fleet
  (admins and maintainers) may switch.
- The switch and the sweep take one MySQL lock (`custom_builtin_policies`), so two
  servers, or a click and the sweep, never make a policy twice.
- A policy's `Key` in the catalog is for good; the name shown can change with a version
  (the sweep renames the policy). A key removed from the catalog: its policy stays in
  Fleet as an ordinary one and the tie is forgotten.

Our files:

- `server/service/custom_builtin_policies.go` — catalog, tables, guards, sweep, endpoints
- `server/service/custom_builtin_policies_mysql_test.go` — tests, incl. the hook lines
- `frontend/custom/BuiltinPolicies/` — the page (`BuiltinPoliciesPage.tsx`), the marks for
  Fleet's screens (`BuiltinMarks.tsx`: tag, hook, button; they keep their own small cache
  so that they also work where there is no query cache), API client, styles, Jest tests,
  `testHandlers.ts`

Hooks in upstream files:

| File | Hook |
|------|------|
| `server/service/global_policies.go` | `DeleteGlobalPolicies`: `ids, err := customBuiltinGuardDelete(ctx, ids) // CUSTOM: builtinpolicies` (+ error return), after the authz check |
| `server/service/global_policies.go` | `ApplyPolicySpecs`: `if err := customBuiltinGuardSpecs(ctx, policies); err != nil { // CUSTOM: builtinpolicies`, after `checkPolicySpecAuthorization` |
| `server/service/team_policies.go` | `modifyPolicy` (serves global policies too): `if err := customBuiltinGuardModify(ctx, id); err != nil { // CUSTOM: builtinpolicies`, after the authz check |
| `frontend/pages/policies/ManagePoliciesPage/ManagePoliciesPage.tsx` | import + `<BuiltinPoliciesButton />` before `{automationsButton}` |
| `frontend/pages/policies/ManagePoliciesPage/components/PoliciesTable/PoliciesTableConfig.tsx` | import; `<BuiltinPolicyTag policyId={id} />` in the name cell; in the checkbox cell `const isBuiltin = useIsBuiltinPolicy(...)` and `if (isBuiltin) return <></>;`; in the "select all" header `const noBuiltin = useAllButBuiltin(headerProps, regularCheckboxProps);` and `: noBuiltin;` in place of `: regularCheckboxProps;` |
| `frontend/pages/policies/details/PolicyDetailsPage/PolicyDetailsPage.tsx` | import; `const isBuiltinPolicy = useIsBuiltinPolicy(policyId);`; `<BuiltinPolicyNote policyId={policyId} />` and `!isBuiltinPolicy &&` on the "Edit policy" button |
| `frontend/router/index.tsx` | lazy page + `<Route path="built-in" ...>` inside `policies`, BEFORE `:id` |
| `frontend/test/default-handlers.ts` | import + `...customBuiltinPolicyHandlers` |

No new hook in `custom.go`'s callers: routes, tables and the sweep step register in
`server/service/custom.go`. `frontend/custom/Groups/GroupsPage.tsx` (ours) shows the tag
in a group's policy tick-list.

Tables (ours): `custom_builtin_policy_sets` (`set_key`, `enabled`, `updated_by`,
`updated_at`), `custom_builtin_policies` (`policy_key`, `set_key`, `policy_id` unique).

Endpoints:

- `GET /api/_version_/fleet/custom/builtin_policies` — the catalog with each set's state,
  the built-in policy IDs, and whether the caller may switch (policy read)
- `PUT /api/_version_/fleet/custom/builtin_policies/{key}` — `{"enabled": true|false}`
  (policy write)

Adding a set or a policy: add it to `customBuiltinSets` (new `Key`s), nothing else. A
policy for macOS needs a test Mac first.

Known limits:

- "Select all" on the Policies page leaves built-in policies out (and is greyed out when
  the page shows nothing else). Through the API, a delete of several policies drops the
  built-in ones from the list without saying so and deletes the rest.
- Fleet's "Reset policy" (clears a policy's results and automation counters) still works
  on a built-in policy: it does not change the policy.
- The edit page of a built-in policy can still be opened by its address; saving is refused.
- A switch is written to the server log and shown on the card ("Turned on by ... on ..."),
  not on the Notifications page or in Fleet's activity feed.
- No command-palette entry (as for Groups and Notifications).
- `fleetctl apply` / GitOps with a policy of a built-in name is refused while the set is
  on, and a GitOps run that wants to delete only built-in policies fails with the refusal
  (we do not use GitOps for policies).

## Feature: appcatalog (apps people install on their own device)

IT keeps a list of apps on the Fleet server: each with the vendor's download link
(tried first), an installer file kept on the server (the fallback), or both; at least one
of the two. The person at a device
opens "App catalog" from the tray icon, sees the apps for that device's group and
platform, and installs one with a button: no administrator password, no approval. An app
that is not on the list can be asked for ("Request an app"), which makes an "App
requested" entry on the Notifications page.

Our files: `server/service/custom_app_catalog.go` (the catalog: tables, upload, the admin
page's endpoints), `custom_app_installs.go` (installs, the device's page, the download,
requests), `custom_app_links.go` (download links: the server's check, add by link, remove a file),
`custom_app_signer.go` (who signed a file), `custom_scripts/install-app.ps1`,
`custom_scripts/install-app.sh`, their tests (`custom_app_catalog_test.go`,
`custom_app_catalog_mysql_test.go`, `custom_app_links_mysql_test.go`),
`frontend/custom/AppCatalog/`.

| File | Hook | Purpose |
|------|------|---------|
| (core) | `InitCustomAppCatalog(ctx)`, `attachCustomAppCatalogRoutes(ue)`, `customAppCatalogTables...`, the loop step `customAppInstallsSweep` in `custom.go`; `customAppInstallsOnScriptResult(ctx, run, output)` in `custom_scripts.go` | Folder, endpoints, tables, timeouts, results |
| `server/service/handler.go` | `attachCustomUploadRoutes(ue.SkipRequestBodySizeLimit().WithHTTPPreAuth(customUploadPreAuth(svc, logger))) // CUSTOM: core` (own line, a blank line after `attachCustomRoutes(ue)`) | Upload endpoints: no body size limit, and the login is checked BEFORE the body is read (Fleet's own `uploadPreAuth`, wrapped by ours, which also takes the server's write time limit off the request: a large upload outlasts it) |
| `server/service/handler.go` | `attachCustomDeviceRoutes(de.WithCustomMiddleware(errorLimiter)) // CUSTOM: core` (right after `de := newDeviceAuthenticatedEndpointer(...)`) | Endpoints signed in with a device's token, behind Fleet's limiter for failed tokens |
| `server/service/handler.go` | `attachCustomOrbitRoutes(oe) // CUSTOM: core` (right after `oe := newOrbitAuthenticatedEndpointer(...)`) | The download, signed in with the agent's key |
| `orbit/cmd/desktop/desktop.go` | `openURL = menu.CustomAppCatalogURL(openURL) // CUSTOM: trayapp` (after `openURL := client.BrowserPoliciesURL(tokenReader.GetCached())`) | The tray entry opens `/device/<token>/apps` instead of "My device" |
| `frontend/components/top_nav/SiteTopNav/navItems.ts` | `// CUSTOM: appcatalog` + the `{ name: "App catalog", ... }` item (before Notifications; left out unless global admin or maintainer) | "App catalog" in the top menu |
| `frontend/router/index.tsx` | `// CUSTOM: appcatalog` + `LazyCustomAppCatalogPage`, `LazyCustomDeviceAppsPage` | Pages, loaded on demand |
| `frontend/router/index.tsx` | `{/* CUSTOM: appcatalog */}` + `<Route path="app-catalog" ...>` (before Groups) | `/app-catalog` |
| `frontend/router/index.tsx` | `{/* CUSTOM: appcatalog */}` + `<Route path=":device_auth_token/apps" ...>` (under `device`, before `sso-error`, OUTSIDE the My device wrapper) | `/device/<token>/apps`, a page of its own without Fleet's menu |

`TestCustomAppCatalogHooks` fails if a merge loses one of them.

Server setting: `CUSTOM_APP_CATALOG_DIR` = the folder for the installer files (mounted
from outside the container). Not set, or not writable: no file can be uploaded (the page
says so); apps with a download link still work. The folder is NOT in a SQL dump; a catalog
whose file is missing says so and wants "Replace file". Devices download from the web
address in Fleet's settings (Organization settings → Fleet web address), so that must be
the address agents use.

Custom tables: `custom_apps` (name, platform, kind, version, file name as uploaded,
stored name, size, SHA-256, install options, signer name + thumbprint, what the file
calls itself for telling "installed", all_groups, who and when; for the link:
`source_url`, `url_signer` (name, shown), `url_signer_id` (SHA-256 of the signing
certificate's whole subject, compared on Windows), `link_checked_at`, `link_problem` +
`link_problem_at`; `stored_name` and `sha256` are empty for an app with no file),
`custom_app_groups
(app_id, group_id)`, `custom_app_installs` (one row per asked install: host, app, the
file's SHA-256 at that moment, who asked, status, reason, the script run). New columns
on `custom_notifications`: `subject`, `link`.

Rules:

- Files: `.msi`, `.exe` (Windows), `.pkg` (Mac), told by their first bytes, not their
  name; at most 4 GB; written straight into the folder while the SHA-256 is counted,
  under a random name (`<32 hex>.<kind>`), never under the uploaded name. An `.exe`
  needs its silent options; an `.msi` always gets `/qn /norestart`; a `.pkg` takes none.
- `.msix` (Windows, added 2026-12-10; code in `custom_app_msix.go`). Told by what is in
  the file, never by its name: a ZIP with `AppxManifest.xml` and `AppxSignature.p7x` at
  its root (`customAppKindOfFile`; a ZIP whose list of files claims more than 200 000
  entries or 16 MB is not opened). Name, version and the package's own name come from
  the manifest; the signer from the signature file (`PKCX` + PKCS #7). Columns added to
  an existing `custom_apps` through `customAppAddedColumns`: `package_name`,
  `package_version` (the package's own, never what IT typed as the version to show),
  `remove_old`.
  - It takes NO install options (refused when saved and again when the script is made).
  - Installed for every user: `Add-AppxProvisionedPackage -Online -PackagePath <file>
    -SkipLicense`, never msiexec. Same checks first as for the other kinds (SHA-256 +
    thumbprint for Fleet's file; `Valid` + signer for a link).
  - Skipped when the same or a newer version is there for every user: before anything
    is downloaded, against `package_version`; and again against the version read from
    the downloaded file. "There for every user" = `Get-AppxProvisionedPackage -Online`
    lists a package of that name. The device answers `already: present`; the app counts
    as installed and the run says "Nothing to do: ...".
  - Tick box "Remove the older version too" (`remove_old`, only kept for an .msix):
    AFTER the new version is in, older versions of that same package are taken off for
    every user (`Remove-AppxProvisionedPackage`, `Remove-AppxPackage -AllUsers`). The
    device answers `old_version: removed|not_removed`; a failed removal never fails the
    install. People lose the old version's settings (the tick box says so).
  - In tests every package command is a stand-in (`-PackageProvider`), and the real
    install and removal functions refuse under `FLEET_CUSTOM_TEST_RUN`. Keep it so.
- Versions, warnings and updates (added 2026-12-17; code in `custom_app_versions.go`;
  screens ONLY in the console app, `/home/indie/fleet-console`, none in Fleet's own
  frontend). No reporting of our own: the version a device has is read from Fleet's
  software inventory (`host_software` → `software.title_id`).
  - Which inventory entry: `custom_apps.software_title_id`. Matched by name when the app
    is saved and every 10 minutes while there is none (`customAppMatchTitle`: Mac bundle
    ID, then the installer's own name, then the app's name, in source `programs` /
    `apps`; then "name + space + anything" if exactly one entry starts so). IT's choice
    (`software_title_id` in `PATCH /custom/apps/{id}`; 0 = automatic again) sets
    `software_title_manual` and is never changed back by the name.
  - Current version (`fillVersion`), never guessed from what devices have: an app with a
    link = what the link gave at the last check (`link_version`); "Not verified" while
    the last check failed (`link_check_problem`) or none was done. A file-only app = the
    file's own version (`file_version`), else what IT typed. What IT types as the
    version of an app with a link is only a label.
  - Link re-check: every 24 hours per app (`customAppLinkRecheckEvery`), one at a time,
    in the background of the minute's pass; also `POST /custom/apps/{id}/check_link`.
    Sends the stored `ETag` / `Last-Modified`; a 304 downloads nothing. A changed signer
    or kind is NOT taken over: the app becomes "Not verified" and IT gets "App link
    changed" (`app_link_changed`, closes itself when the link is right again).
  - Comparing: the first three numbers only (`customVersionParts`); what cannot be
    compared is never "behind".
  - Behind is a warning: counts on `GET /custom/apps` (`versions`, `devices_installed`,
    `devices_behind`), `GET /custom/apps/{id}/devices`, `GET /custom/hosts/{id}/apps`.
    Table `custom_app_behind (app_id, host_id, since, notified_at)`, kept every 10
    minutes. Notification `app_devices_behind`: one open entry per app once a device is
    behind for 14 days (`customAppBehindGrace`); marked as done by IT it only comes back
    when another device crosses the 14 days; closes itself when nobody is late.
  - "Fleet updates it" (`fleet_updates`, off by default): every 10 minutes each behind
    device that is offered the app gets the ordinary install (source `update`, shown
    under Automatic runs), one try per device and version
    (`custom_app_installs.target_version`; an update that got no answer or was called
    off is tried again). Never on a device with a live lock or an open erase, nor one
    whose agent cannot run scripts; at most 20 per app and pass. The Update button is
    the ordinary `POST /custom/apps/{id}/install`.
- The server reads who signed the file (our own small readers for the four formats)
  and keeps the name and the certificate's thumbprint. A file with no readable signature
  is refused unless "Allow a file without a vendor signature" is ticked.
- Whether the signature is VALID is decided on the device, by the system: Windows
  `Get-AuthenticodeSignature` must say `Valid` and the signer's thumbprint must be the
  stored one; Mac `pkgutil --check-signature` must pass and name the stored signer.
  Before that the SHA-256 must match. A file taken without a signature is installed
  after the SHA-256 check alone.
- Download link (the primary source). https only, no sign-in part, at most 1000
  characters. A link gives the vendor's current version, so there is NO SHA-256 for it:
  what it gives must be signed by its vendor. An unsigned installer can only be a file.
  - When a link is saved (new or changed) the SERVER downloads it once, with Fleet's own
    HTTP client (it refuses addresses inside the server's network; every redirect must
    be https), to see that it gives an `.msi`, `.exe`, `.msix` or `.pkg`, read the signer, and
    (for a new app) name, version and size. Nothing of it is kept. One check at a time;
    the server needs a way out to the internet. Saving other settings with the same
    link checks nothing.
  - On the device, link first: download (https on every redirect), first bytes must be
    the app's kind, then Windows: `Get-AuthenticodeSignature` says `Valid` AND the
    SHA-256 of the signer certificate's subject equals `url_signer_id` (a renewed
    certificate of the same vendor has the same subject; another company's certificate
    with the same display name does not). Mac: `pkgutil --check-signature` passes, says
    "signed by a developer certificate issued by Apple", and names the same signer.
  - If any of that fails and the app has a file, the file is installed (SHA-256 and
    signer thumbprint as before); the device says so (`source: file`, `url_problem:
    <keyword>`), the run's line says "Installed, from the file kept in Fleet. The
    vendor's link did not work: ...", and the catalog shows "Link failed: ..." on the
    app until an install from the link works again or the link is saved anew. With no
    file, the install fails with that reason.
  - A link and a file of one app must be the same kind (one set of install options).
    The last source cannot be taken away: clearing the link needs a file, "Remove file"
    needs a link. Changing or clearing a link calls off the app's waiting installs.
  - A file missing on the disk: an app with a link is installed from the link alone.
- An app is offered to every device of its platform (`all_groups`, also devices in no
  group) or only to the picked groups, group 0 being the devices in no group (see
  "groups"). The console has one picker for both: nothing picked = every device. IT can install any app on any device of the
  right platform (from an "App requested" entry), whatever its groups.
- An install is one of our built-in scripts (`builtin:install-app`,
  `builtin:install-app-mac`), run by Fleet's agent as SYSTEM / root, listed under
  Automatic runs as "Install app: <name>" with who asked: the device's "Used by" email
  (source `device`) or the admin's.
- The download is our own endpoint, `POST /api/fleet/orbit/custom/app_installer`, signed
  in with the agent's key: a device only gets the file of an install that is waiting FOR
  IT, and only while the app's file is still the one the install was asked for.
- The device answers in keywords only (`FLEET-APP-INSTALL v1`, `result:`, `reason:`,
  `installer_exit:`, `restart: needed`); every word shown is the server's
  (`customAppInstallReasons`). Exit codes 3010 and 1641 count as installed.
- "Installed" on the device's page: Fleet's software inventory has the app (by the name
  or bundle ID the file gives), or our last install of it on that device succeeded.
  After an install the device is asked to refetch. This "Installed" does not compare
  versions; that is done separately (see "Versions, warnings and updates").
- What the device's own list says about each app, besides its state (added 2026-12-22,
  for the "Indie Services" desktop app; Fleet's own page `/device/<token>/apps` does not
  show it): `description` (what the app is for; `custom_apps.description`, at most 300
  characters, kept as one line, set in the console app's form), `installed_version`,
  `current_version`, `update_available`, and `problem` also for a failed UPDATE of an app
  that is there (status `installed`). An update that went through since the device last
  reported its software already counts (`customDeviceVersion`): the new version is told
  and no update is offered. An app whose inventory entry has another name (picked by IT)
  now counts as installed there too.
- Required apps (added 2026-12-22; `custom_app_required.go`; a tick box in the console's
  form): Fleet installs the app by itself on every device it is offered to that does not
  have it, and again when it goes missing. Off by default; admins and maintainers.
  - Which devices: platform and group as for the device's list; software reported at least
    once; seen in the last day; can run scripts; no live lock, no open erase. At most 20
    per app and pass; the pass runs every 10 minutes, and within a minute after an app is
    saved.
  - "Has it": Fleet's inventory reports it in whatever version (the linked entry, or a
    program of the same name / bundle ID, also with another version in its name: "7-Zip
    23.01 (x64)" for "7-Zip 24.08 (x64)"; a browser extension of that name does not
    count). An app the inventory never shows counts as there once a required install of
    ours succeeded, until the device enrolls afresh. `custom_app_installs.seen_at` is when
    a device first reported the app after an install: only then can it go missing.
  - At most 3 tries per device within 7 days, an hour apart at least; the count starts
    again when IT saves the app (`custom_apps.required_tries_from`) or the device enrolls
    afresh. No answer, canceled and withdrawn do not count. "App install failed" comes
    after the last try only, and closes when an install works.
  - Waiting required installs are withdrawn when the app is no longer required or no
    longer offered to the device. A lock or an erase takes all installs Fleet started by
    itself (required, updates) out of the device's queue first
    (`customAppUnaskedStepAside` in our `custom_lock.go` and `custom_erase.go`).
  - It installs what is missing; an OLD version is only updated with "Fleet updates it".
  - Known limits: an app that installs and keeps disappearing uses up its 3 tries a week
    without an alert; an app with only a link that Fleet could not check ("Not verified")
    is not installed until the check works; a missing installer file is only in the
    server's log.
- Hidden apps (added 2026-12-22; "Hide on devices" in the console's form; `custom_apps.hidden`):
  not on the list people see on their device, and not installable from there
  (`customAppsOfferedTo`). Required, "Fleet updates it", warnings, alerts and IT's own
  installs go on as before. Meant for Indie Services itself.
- One install of an app per device at a time; at most 10 that the person asked for waiting per device. An install
  asked at the device that gets no answer in 1 hour is "failed" (and its script is
  canceled); one asked by IT waits 7 days. A late answer from the device still counts.
  Replacing or removing an app calls off its waiting installs.
- A failed install makes an "App install failed" entry (needs attention); a later
  successful install of that app on that device closes it.
- A request: app name (100), why (500, kept as one line), web address (500; http or
  https only, no sign-in part, no spaces or invisible characters). At most 5 open per
  device; the same app name twice is refused. It is the only text a device's user can
  put on the Notifications page: shown as plain text, the address never as a link.
- One change to the catalog at a time (edit, replace file, remove): MySQL's lock
  `custom_app_catalog`, and the app is read again under it. A request from a device
  takes a lock per device, so the limit of 5 holds against many at once.
- An answer from the device always settles its install, also one the server had given
  up on, one canceled in Fleet, or one called off because the app's file was replaced.
- The script on Windows: the agent's key is read inside the download function and is
  never handed to a function or command (PowerShell's module logging would write it to
  a log ordinary users can read); `TEMP`/`TMP` are set to a folder under Program Files
  before anything is compiled or installed (SYSTEM's own `C:\Windows\Temp` can be
  written to by ordinary users). The line under Automatic runs is the server's wording.
- A device with a lock on its way or in place gets no install queued from its page.
- The folder is tidied by the minute's pass: cut-off uploads and installer files no app
  points to, once they are a day old. Files of other names are never touched.
- Who: the catalog page, uploads and "Install on this device" need what running a
  script needs in Fleet (global admins and maintainers). The device's page needs the
  device's token and only ever acts on that device.

Custom API endpoints:

- `GET /api/latest/fleet/custom/apps` → `{apps, groups, ready, setting, max_size}`
- `POST /api/latest/fleet/custom/apps` (multipart: `settings` JSON first, then `file`;
  `settings.url` adds the link too)
- `POST /api/latest/fleet/custom/apps/link` (JSON settings with `url`: an app with a link
  and no file)
- `POST /api/latest/fleet/custom/apps/{id}/file` (same form: a first or a newer file)
- `DELETE /api/latest/fleet/custom/apps/{id}/file` (the file goes, the link stays)
- `PATCH /api/latest/fleet/custom/apps/{id}` (settings; `url` sets, changes or with `""`
  clears the link), `DELETE /api/latest/fleet/custom/apps/{id}`
- The link and PATCH endpoints are registered with the upload ones (no write time limit:
  checking a link takes as long as the download).
- `POST /api/latest/fleet/custom/apps/{id}/install` `{host_id}`
- `GET /api/latest/fleet/device/{token}/custom/apps` → the device's list with each app's state
- `POST /api/latest/fleet/device/{token}/custom/apps/{id}/install`
- `POST /api/latest/fleet/device/{token}/custom/app_requests` `{name, reason, url}`
- `POST /api/fleet/orbit/custom/app_installer` `{orbit_node_key, install_id}` → the file

Known limits:

- Never run on a real device; the Mac script has never run at all (no test Mac).
- The tray entry needs a device with OUR tray app (a new installer); Windows only for
  now. On a device with Fleet's own tray app the page still opens by its address.
- Fleet stops a script after its script timeout (agent options,
  `script_execution_timeout`, 5 minutes by default): a large installer needs it raised.
- An app installed per user (not for the whole machine) installs for SYSTEM, not for
  the person: use the vendor's machine-wide installer.
- No uninstall. Versions are checked and apps can be updated since 2026-12-17 (see
  "Versions, warnings and updates", with its own limits). A fallback file is still
  replaced by hand (the page suggests every 3 months). The version shown for an app
  with a link is what the link gave at its last check (daily), or what IT typed.
- Links, knowingly: the server only reads who signed what a link gives, it does not
  judge the signature (the device does), so a link to a file with a made-up signature is
  saved and then fails on devices; a vendor whose certificate subject changes (new
  address, new legal name) fails with "signed by someone else" until the link is saved
  again; a link that needs a browser (a download page, a cookie, a button) is refused;
  the device's download of a link has only been tried on its own on the admin PC, never
  as part of a real install.
- Versions, knowingly: whether `.msix` apps are in Fleet's Windows inventory is NOT
  known (check on a real PC; if not, the install script has to report the version); an
  automatic match only looks at `programs` (Windows) and `apps` (Mac), anything else is
  picked by hand; a device that reports two versions of one entry counts with the higher;
  after an update the device still shows as behind until its next software report (about
  an hour), and is not updated twice meanwhile; an `.msi` / `.exe` that does not upgrade
  in place must not have "Fleet updates it"; the daily re-check needs internet from the
  Fleet server and a vendor that answers `ETag` or `Last-Modified` (else the file is
  downloaded once a day); a link's label follows the link at each check; the device's
  own page (`/device/<token>/apps`, in Fleet's frontend) shows none of this.
- `.msix`, knowingly: never run on a real device (`Add-AppxProvisionedPackage` and the
  removals are untested for real); only a PROVISIONED package of the same name counts as
  "already there": the classic Slack (machine-wide `.msi` / `.exe`), or an .msix a person
  installed only for themselves, is neither seen by the skip nor removed by the tick box;
  people who are signed in get the app at their next sign-in, while Fleet already says
  "Installed"; a package that needs other packages (frameworks such as VCLibs) fails,
  no `-DependencyPackagePath` is passed; `.msixbundle` is refused (its manifest is not
  at the root); a device that has the version the link gave when it was saved is not
  moved to the vendor's newer one (the catalog installs, it does not update).
- No command-palette entry (as for our other pages).
- Left from the reviews, knowingly: a device's user can queue installs of every app
  offered to it, and a lock or erase asked for afterwards waits behind them (each at
  most the script timeout); a login that may not manage the catalog (GitOps role) can
  still send a file before being refused (it is deleted); the Mac check goes by
  `pkgutil`'s exit code (verify on a Mac); the web address of a request may use
  look-alike letters (it is text to copy, never a link).

## Feature: agentprotection (Windows: a removed agent is put back)

Built 2026-12-18. Windows only; Mac is left out for now. Off until an admin turns it on
(console: Settings → Agent protection). Screens are in the console only.

### What it does

The agent and Windows' own MDM client are two separate lines to a device. A device that
still checks in over MDM while its agent is silent has had its agent stopped or
uninstalled. Then:

0. While protection is on, every device Fleet had relaxed to one MDM check-in every 8
   hours (it does that for every device whose agent can wake MDM) checks in every HOUR
   instead (since 2026-12-18, the user's choice: an agent removed right before a check-in
   was otherwise unnoticed for 8 hours). Sent at the device's next check-in, once;
   `poll_minutes` holds what we last sent. Off again: Fleet's 8 hours are sent back at
   the next check-in.
1. First MDM check-in with an agent not seen for 10 minutes: the device is a suspect
   ("Agent silent"), and its check-ins are set to once a minute.
2. Still no agent 15 minutes later: Fleet queues Windows' own "download this .msi and
   install it" MDM command (`EnterpriseDesktopAppManagement`, the same settings Fleet's
   core uses for its stock agent) pointing at OUR installer on this server, and raises
   "Agent removed".
3. Sent again every 30 minutes, 3 times in all. Then "Agent not put back", and the
   check-ins go back to hourly.
4. When the agent reports again: both entries close, a record "Agent is back" is added,
   and the check-ins go back to hourly (at the device's next check-in).

Also:

- A built-in configuration profile, "Keep MDM connected (agent protection)"
  (`Experience/AllowManualMDMUnenrollment` = 0), exists while protection is on and Windows
  MDM is on. Fleet delivers it like any uploaded profile (it shows under Fleet's OS
  settings). Our pass every minute puts it back when it is changed or deleted, and removes
  it when protection is turned off. It is the only profile this fork manages.
- "Device silent": a Windows device not heard from for 14 days, neither by its agent nor
  over MDM (only while protection is on). Closes by itself when it is heard from.
- Per-device pause (device page, admins and maintainers), for IT's own work: nothing is
  watched or sent, and open agent entries for that device are closed in that person's name.
- A new built-in policy set, "Windows MDM" → "MDM is on (Windows)" (registry: an enrolment
  whose provider is Fleet), on failure: notify. Off until switched on, like every set.

Nothing is done for a device that is locked (it does not start Windows) or has an erase
open, nor for one deleted from Fleet.

### The installer

- Uploaded by a global admin on the settings page. Must be an agent installer built with
  `fleetctl package --type=msi` (told by its upgrade code); its product code, version and
  SHA-256 are read at upload. Kept in the App catalog's folder (`CUSTOM_APP_CATALOG_DIR`)
  as `agent-<32 hex>.msi`, one at a time; a replaced file is deleted after an hour.
- It contains the enroll secret, so it is never at a guessable address. Each command gets
  its own address: `/api/latest/fleet/custom/agent_installer/<64 hex>/fleet-agent.msi`,
  256 random bits, stored only as a SHA-256, valid 1 hour and 15 minutes from its first
  use, bound to the file that was current then, and ended when the agent is back, the
  device is paused, protection is turned off or the installer is removed. Why this
  short: Fleet's own MDM command list shows a command's text to read-only users
  (observers) too, so they can see the address while it is live (security review,
  2026-12-18; accepted with these limits). GET and HEAD, byte ranges answered (Windows downloads in pieces). No
  login: Windows' MDM client has none to give.
- The device that installs it enrolls with the secret inside. It stays the same host
  record (same hardware), and a device already in a group stays in it.

### Rules

- Only global admins switch protection and change the installer. Everyone who can see
  devices can read the state.
- Fleet's own note of a device's check-in schedule (`poll_schedule_relaxed`) is never
  written by us; we queue the same command Fleet does (`buildPollScheduleCommand`).
- The session hook must never fail an MDM check-in: errors are logged, panics caught.

### Known limits

- A maintainer's upload is written to a temporary file before the admin check refuses it
  (Fleet's pre-check of uploads lets maintainers through, as for App catalog files).
- A profile named "Keep MDM connected (agent protection)" that someone else made is
  never touched; ours is then not created and the log says so each minute.
- Someone with administrator rights who removes BOTH the agent and the MDM connection
  (by force; the profile only takes the button away) is not stopped. Only "MDM is on"
  cannot fail then either (no agent to ask): "Device silent" after 14 days is the signal.
- Speed: a device checks in over MDM every hour while protection is on, so the first
  sign can take that long, plus 15 minutes. A device restart also makes an MDM check-in.
- A device that is on but cannot run its agent for another reason (broken install,
  security software) is treated the same: it gets the installer. That is intended.
- NOT verified on a device (2026-12-18): that Windows installs the same .msi product
  again after an uninstall through this command; that the profile hides "Disconnect";
  the download by Windows' own client (BITS) from our address; how long an uninstalled
  agent's leftovers (`C:\Program Files\Orbit`) matter to the new install.

### Files

- `server/service/custom_agent_protection.go` — everything (tables, installer, download
  address, the MDM command, the session hook's logic, the minute's pass, the profile,
  endpoints); `custom_agent_protection_mysql_test.go`.
- Registered from `custom.go` (tables, the pass, routes) and `custom_app_catalog.go`
  (the upload route, with the other uploads). Notification kinds in
  `custom_notifications.go`; the policy set in `custom_builtin_policies.go`.
- Console: `src/pages/settings/AgentProtectionSettings.tsx`,
  `src/pages/device/AgentProtectionCard.tsx`, names in `src/pages/alerts/notificationTypes.ts`.

### Hooks

| File | Hook | Purpose |
|------|------|---------|
| `server/service/microsoft_mdm.go` (`processNewSessionAlert`) | `customOnWindowsMDMSession(ctx, enrolledDevice) // CUSTOM: agentprotection` (first line of the function) | A Windows device starts an MDM check-in. Fleet keeps no record of that; it is our only sign that a device is alive while its agent is silent. Without it nothing is ever detected or sent |
| `server/service/handler.go` | `attachCustomPublicRoutes(ne) // CUSTOM: core` | Listed under Core: the installer's download address |

### Tables

`custom_agent_protection_hosts` (per device: pause, last MDM check-in, where it is in the
steps above), `custom_agent_installer` (one row: the file), `custom_agent_installer_tokens`
(download addresses, hashed). Setting `agent_protection` in `custom_settings`.

### Endpoints

- `GET /custom/agent_protection` — state, installer, counts. `PUT` `{enabled}` — admin.
- `POST /custom/agent_protection/installer` (multipart `file`), `DELETE` — admin.
- `GET /custom/hosts/{id}/agent_protection`; `PUT` `{paused}` — admins and maintainers.
- `GET|HEAD /custom/agent_installer/{token}/fleet-agent.msi` — no login (above).

Notification kinds: `agent_removed`, `agent_not_back`, `device_silent` (need attention),
`agent_back` (a record).

## Feature: trayapp (our own tray app in the agent)

The tray app on devices ("Fleet Desktop", `orbit/cmd/desktop`, MIT) with our icon and a
shorter menu: the version line and "App catalog" (opens the device's App catalog page in
the browser, see the appcatalog feature; greyed out while the device has no connection).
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
