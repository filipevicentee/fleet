@AGENTS.md

# Custom Fleet fork: project context

## Goal and hard constraints

We are replacing JumpCloud ($2/device/month) as our company MDM with a self-hosted fork of Fleet (fleetdm/fleet).

1. **Fleet free tier only. Fleet Premium is NOT an option.** Every missing feature is built by us as an add-on.
2. **Never copy, adapt, or enable code from `ee/`** (commercial license). Only modify MIT-licensed core code, and only through our own files and minimal hooks (see rules below).
3. **Every feature must work on macOS AND Windows.** The fleet is moving to ~99% Macs, so **macOS is the primary platform**: design for Mac first, then Windows. A feature that only works on Windows is not done.
4. Prefer building **outside** Fleet's code (scripts, configuration profiles, policies, REST API, webhooks). Change Fleet's code only when a feature needs to appear in Fleet's UI/API or when a Fleet gate blocks it.

## How devices are managed today (our workflow)

- IT sets up each Mac/PC manually, then enrolls it from a USB stick: install the fleetd package (`fleetctl package --type=pkg` / `--type=msi`), then turn on MDM.
  - Mac: manual enrollment via Fleet Desktop → My device → Turn on MDM → install profile in System Settings (needs admin password). Profile is user-removable without ABM (ABM/zero-touch is Premium, not used).
  - Windows: MDM turns on automatically after the agent is installed and a user signs in.
- Users are **standard users** (not admins) so they can't remove MDM or agents. IT uses a separate local admin account.
- Identity: Google Workspace. No GCPW, no Google device management, no Entra. Devices use **local accounts**.

## What Fleet free gives us (use, don't rebuild)

- Agent (fleetd) enrollment; Apple MDM (manual enrollment, APNs cert) and Windows MDM
- Configuration profiles (Apple .mobileconfig / DDM, Windows CSPs), except gated payloads (FileVault, BitLocker, OS updates)
- Scripts (macOS shell as root, Windows PowerShell as SYSTEM)
- Policies (osquery SQL yes/no checks) + webhooks on failure
- Labels, inventory, vulnerability scanning, reports
- REST API, GitOps (fleetctl), SSO for admin login
- Host end-user email via `PUT /api/v1/fleet/hosts/{id}/device_mapping`

Premium-only in Fleet (we build our own version or skip): disk encryption enforcement + key escrow, OS update enforcement, software deployment/self-service, remote lock/wipe, fleets (device groups), RBAC, audit log, policy automations (scripts/software/profiles on failure), zero-touch (ABM/Autopilot), MDM migration, host renaming.

## Features to build (priority order, all must support Mac + Windows)

| # | Feature | Approach | Difficulty |
|---|---------|----------|------------|
| 1 | Host display names (in progress) | Custom name shown instead of hostname; original kept (spec under Current status) | Medium |
| 2 | "Used by" email | Own card replacing Fleet's Premium-only User card, calling Fleet's existing `device_mapping` API. IT sets it at hand-out. Same for Mac/Windows; no backend change | Easy |
| 3 | Disk encryption + key escrow | See "Disk encryption design" below | Medium |
| 4 | MDM-removed alert | Policy `SELECT 1 FROM mdm WHERE enrolled = 'true';` (Mac) + Windows equivalent; webhook on failure | Easy |
| 5 | Standard users only | Script removes non-IT users from admin group (Mac: `dseditgroup`; Windows: local Administrators) + policy alerting if a non-IT admin appears | Easy |
| 6 | Break-glass local admin | Script creates/rotates an IT admin account with a random per-device password. Script output is stored by Fleet, so encrypt the password with our escrow cert (same as recovery keys) | Medium |
| 7 | Password reset (local accounts) | Host-page button: asks for username, runs one-off script via API that sets a random temporary password (Mac: `sysadminctl -resetPasswordFor`; Windows: `net user` + `/logonpasswordchg:yes`). Mac caveat: FileVault/Secure Token/login keychain; after a restart the FileVault screen may need the old password → recovery path is the escrowed FileVault key (feature 3) | Medium-Hard |
| 8 | OS update enforcement | Mac: check whether Fleet core gates DDM software-update declarations (likely gated like FileVault); if so, same gate approach as feature 3. Scripts (`softwareupdate`) are unreliable on Apple silicon. Windows: script setting Windows Update policy registry values. Plus policies checking OS version | Medium |
| 9 | App deployment | Scripts installing from our own file share (Mac: `installer -pkg`; Windows: MSI/winget) | Medium |
| 10 | Remote lock / wipe | Mac needs Apple MDM commands (DeviceLock / EraseDevice), not scripts. First verify whether core's run-MDM-command API is license-gated. Windows: MDM RemoteWipe / script. Wipe requires an explicit confirmation step in our UI | Medium-Hard |
| 11 | Auto-remediation | Small service receiving policy-failure webhooks and running fix scripts via the API | Medium |
| later | RBAC, audit log | Would need deep core changes, avoid for now (device groups are built, see Current status) | Hard |

## Disk encryption design (feature 3)

- **One escrow key pair we own.** Public cert is embedded in profiles/scripts. Fleet's database only ever stores ciphertext. Originally the private key was never on the Fleet server; **decision 2026-11-23: the server is given `escrow.pfx` + passphrase (env vars) so keys can be shown in the UI with one click.** Whoever controls the server can therefore read every escrowed key; a database leak alone still reveals nothing. Copies of the private key stay in the password manager.
- **Mac (FileVault):**
  - Configuration profile uploaded via OS settings: `FDEFileVault` (enable, deferred to next login, don't show key to user) + `FDERecoveryKeyEscrow` encrypting the key with our cert (+ cert payload). macOS then writes the encrypted key to `/var/db/FileVaultPRK.dat`.
  - Fleet free rejects FileVault payloads ("can't include FileVault settings"). The check is in MIT core: `server/mdm/apple/mobileconfig/mobileconfig.go` (`ScreenPayloads`), called with `svc.config.MDM.IsCustomDiskEncryptionEnabled()` (`server/config/config.go`, server setting `FLEET_MDM_ENABLE_CUSTOM_DISK_ENCRYPTION`). Fleet's docs label this Premium; the user decides how to handle this gate after checking Fleet's license terms. Preferred fork approach: a minimal `// CUSTOM: diskencryption` hook allowing only our own profile identifier.
  - Collect: Fleet script reads `/var/db/FileVaultPRK.dat` and outputs it (already encrypted).
  - Already-encrypted Macs: deploy **Escrow Buddy** (Netflix, open source) to generate a new key at next login, which is then escrowed by the profile.
- **Windows (BitLocker):** script enables BitLocker (TPM + recovery password), encrypts the recovery key with our cert via `Protect-CmsMessage` (cert needs Document Encryption EKU), outputs ciphertext. No MDM profile needed.
- **Viewing keys:** in the UI, the "BitLocker recovery key" card on the host page (server-side decryption, every reveal logged). Also the CLI tool for IT (`custom/bitlocker/fleet-bitlocker-recovery`): fetches a host's latest escrow output via the Fleet API and decrypts locally; needed for backups, deleted hosts and when the server is down.
- **Status:** policies checking encryption is on (Mac: `SELECT 1 FROM disk_encryption WHERE filevault_status = 'on' LIMIT 1;` — verify on a test Mac; Windows: BitLocker status query).
- **Must test full recovery on real hardware** (forgotten password → unlock with escrowed key) on both platforms before trusting it, and after every Fleet update.

## Rules for changes to Fleet's code (keep merges easy)

1. All custom code goes in NEW files we own; new files never conflict.
   - Go: new files in existing packages, e.g. `server/service/custom_host_names.go`
   - Frontend: `frontend/custom/<Feature>/`
2. Upstream files get only minimal one-line hooks, each marked `// CUSTOM: <feature>` (or `{/* CUSTOM: <feature> */}` in JSX). List every hook in `CUSTOM.md`. After a merge, `git grep "CUSTOM:"` must find all of them.
3. Never modify Fleet's tables or migrations. Custom tables are prefixed `custom_`, created by our code at startup with `CREATE TABLE IF NOT EXISTS`, outside Fleet's migration system. No foreign keys to Fleet tables.
4. Fleet wraps its datastore in a caching layer (`cached_mysql`), so new datastore methods aren't reachable via `svc.ds` without changing `fleet.Datastore`. Don't change that interface or `fleet.Service`; use our own DB access.
5. Every custom endpoint must perform an authorization check (Fleet rejects endpoints that skip authz). Routes are registered in `attachCustomRoutes(ue)` (our file), hooked in `server/service/handler.go` after `ue.HandlerRegistry = registry`.
6. Secrets (recovery keys, temporary/admin passwords) must never be stored in plaintext in Fleet: script contents and outputs are stored in Fleet's database. Encrypt with our escrow cert or force immediate change.
7. One commit per feature, message prefixed `CUSTOM:`. Write tests for each hook so a bad merge is caught.

## Update plan

- Branch `custom` is based on release tag `fleet-v4.94.1` (Fleet has no v5 release yet). Always base on release tags, never upstream `main`.
- Remotes: `origin` = our fork, `upstream` = fleetdm/fleet (fetches `main` + tags only).
- Update every ~3 months, or immediately for security fixes (watch Fleet's GitHub security advisories):
  `git fetch upstream --tags && git rebase --onto <new tag> <old tag> custom`
- Merge checklist: fix conflicts in hook lines only; `git grep "CUSTOM:"` matches `CUSTOM.md`; run tests; **confirm our FileVault profile still uploads** (Fleet may change that gate); test disk-encryption escrow + recovery; rebuild the image.
- Always back up the database before deploying; the server must be the same or newer version than the database has seen.

## Current status

- DONE (deployed to the lab server as `custom2`, verified working; not committed yet): host display names (feature 1). Hooks and endpoints listed in `CUSTOM.md`.
  - Every host has a display name. A background job (every minute) snapshots the host's own name (computer name, else hostname) into `custom_host_names` once osquery has reported details; after that it changes only when IT edits it. It does NOT follow later renames on the device. The original name is never changed and is shown in the edit dialog.
  - Display names can only be edited, never deleted: no DELETE endpoint, no reset button, no delete code. Rows of deleted hosts are left in place (host IDs aren't reused).
  - Endpoints: GET/PUT `/api/_version_/fleet/custom/hosts/{id}/name`. Authz via our own `authz.Authorizer` + `ds.HostLite` captured at startup (`svc` in handlers is wrapped by `NewMetricsService`, so `*Service` isn't reachable).
  - Overlay: host list (whole table loaded once per request, since the list is streamed), hosts-in-label list, host details and "My device", and the activity feed (dashboard + host page; rewrites `host_display_name` by `host_id` at list time, stored activities unchanged).
  - Search: host search matches custom names too (one hook in the datastore's `hostSearchLike`, gated by `fleet.CustomHostNamesReady` so Fleet's own tests and a server without our table are unaffected). Sorting by the Host column still uses the device's own name.
  - UI: pencil button next to the host name (admins/maintainers only) opening `frontend/custom/HostNameEditor/`.
  - Known limitations: sorting in the hosts table, webhooks, activity streaming/audit export, CSV export and names shown inside target pickers still use original names.
  - The hello test endpoint was replaced by these endpoints.
- BUILT (code + tests, not deployed, not committed): "Used by" email (feature 2). Hooks in `CUSTOM.md`.
  - Fleet's host-page User card (IdP fields, Premium-only) is replaced by our `frontend/custom/UsedByCard/`: one "Used by" email, Add/Edit for admins/maintainers, read-only on My device. Keeps Fleet's "My device" button.
  - Stored as Fleet's `custom` device mapping via the free `PUT /hosts/{id}/device_mapping`.
  - Removal ADDED on 2026-11-30 at the user's request (the first version was change-only, also at his request): saving the edit dialog with an empty field removes the email, the way Fleet's own user dialog works. Fleet free has no call for that, so there is one endpoint of ours, `DELETE /custom/hosts/{id}/used_by` (`server/service/custom_used_by.go`). Display names stay edit-only.
  - Hosts table "User email" column: our email ranks above Google Chrome profile emails (one-line hook in `HostTableConfig.tsx`); Chrome emails stay in the "+N" tooltip.
- WORKING and recovery-tested on the test PC (not committed): BitLocker + escrow (feature 3, Windows part). Files in `custom/bitlocker/`, see its README. The script, policies and tool need no Fleet code changes.
  - Escrow key pair generated 2026-11-13 (RSA 4096, cert valid 10 years, Document Encryption EKU). Public cert: `custom/escrow/escrow.crt`. Private key + PFX + passphrase must live in the password manager, not in the repo or on the server.
  - Script encrypts with .NET `EnvelopedCms` (AES-256-CBC set explicitly; `Protect-CmsMessage` on Windows PowerShell 5.1 could fall back to 3DES). Decrypt with `openssl cms -decrypt`.
  - Each run rotates: new recovery password escrowed first, older ones removed after. Recovery tool picks the newest run whose output holds a key.
  - Decision 2026-11-13: XTS-AES 128 is accepted. Windows 11 24H2 auto-encrypts with it during first setup and the strength can't be changed afterwards; only drives still decrypted when the script runs get XTS-AES 256.
  - Verified on DESKTOP-B4DHO95 (PC-1, HP ProBook, Windows 11 Pro 24H2) on 2026-11-13: key escrowed and decrypted end to end; protection On; both policies pass. Findings: Windows had pre-encrypted the drive (used space only, XTS-AES 128) and left protection OFF even at 100%, so the script now switches protection on explicitly (`Resume-BitLocker`) in every run; encryption stalls on battery and resumes on AC.
  - Recovery tool: looks hosts up by ID/hostname/serial/UUID/display name, pages through all activities and also uses the host's script list (survives activity expiry); `--backup DIR` exports every Windows host's ciphertext (keys are otherwise unreachable once a host is deleted from Fleet). Tests: `python3 custom/bitlocker/test_recovery.py`.
  - Forced-recovery test PASSED on PC-1 on 2026-11-23 (done by the user): unlocked with the key from the tool, script re-run, new key matches.
  - Still open: private key files still in `C:\Users\admin\fleet-escrow-keys\` (copy to password manager); switching protection on while a drive is still encrypting is untested; not done: avoid plaintext in PowerShell module logging, hard-coded `C:`.
- BUILT (code + tests, not deployed, not committed): recovery key card (`recoverykeys`). Hooks, endpoints, env vars in `CUSTOM.md`.
  - Host page card for Windows hosts: blurred placeholder, Show key (auto-hides after 60 s), Copy key. Admins/maintainers reveal; observers see status only.
  - `server/service/custom_recovery_keys.go`: finds the newest escrow output in Fleet's `host_script_results` (by marker), decrypts with the key pair from `CUSTOM_ESCROW_PFX_FILE` / `CUSTOM_ESCROW_PFX_PASSPHRASE` (smallstep/pkcs7 + sslmate/go-pkcs12, both already Fleet dependencies), records every reveal in `custom_recovery_key_views` and refuses if it can't.
  - Deploying needs the .pfx mounted into the Fleet container and the two env vars (see `custom/bitlocker/README.md`).
- Backend entry points are now shared: `server/service/custom.go` has `InitCustom` (hook in `serve.go`) and `attachCustomRoutes` (hook in `handler.go`), both marked `CUSTOM: core`. New backend features register there; no new hooks in those two files.
- BUILT (in image `custom4`, not deployed, not committed): hosts table shows "User email" and "Serial number" by default (`CUSTOM: hostcolumns` in `HostTableConfig.tsx`).
- BUILT (in image `custom4`, not deployed, not committed): theme/branding. Accent color `#FF5B00` instead of Fleet's green via `frontend/custom/theme/_styles.scss` (CSS variable overrides, light + dark; dashboard chart scale and the page-top wash `--gradient-background` too), favicon from `frontend/custom/branding/favicon.png`. Hooks: last line of `frontend/index.scss` (`CUSTOM: core`, loads all `frontend/custom/**/_styles.scss`, so custom components can now have stylesheets) and the favicon link in `react.ejs`. Checked with screenshots of a throwaway local server (light, dark, dashboard, host page).
  - Gotchas learned: `make generate` deletes uncommitted files under `assets/` (keep our images elsewhere); webpack inlines images under 8 KB as `data:` URLs; this shell exports `MYSQL_TEST=1`/`REDIS_TEST=1`, so Go tests that use Redis would hit the lab's Redis on 6379 while it is up (unset them or avoid those tests).
  - A plain `go build ./cmd/fleet` binary serves the API but not the web interface ("Assets may not be used when running Fleet as a library"); for a preview server build with `go build -tags full,fts5,netgo -o build/fleet ./cmd/fleet` after `make generate`, or use `make fleet-static`. To stop the preview server find its PID by port (`ss -ltnp | grep :8081`); `pkill -f`/`pgrep -f` patterns match the shell running them.
  - Local preview recipe (no lab needed): dev MySQL/Redis on other ports (`FLEET_MYSQL_PORT=3308 FLEET_REDIS_PORT=6380 docker compose up -d mysql redis`), `./build/fleet prepare db --dev --mysql_address=127.0.0.1:3308`, `./build/fleet serve --dev --mysql_address=127.0.0.1:3308 --redis_address=127.0.0.1:6380 --server_tls=false --server_address=127.0.0.1:8081`, fake hosts with `go run ./cmd/osquery-perf`. Screenshots without a browser session: `custom/tools/preview-screenshots.ps1` drives headless Edge on the Windows side (`powershell.exe -File ... -BaseUrl http://localhost:8081 -TokenFile <api token file> -OutDir <dir> -PlanFile <json list of {name, path, theme, height, wait, js}>`).
- The user set the organization logo in Fleet's settings themselves (replaces Fleet's dots logo in the nav). Declined for now: renaming leftover "Fleet" texts, hiding Premium-only screens.
- DEPLOYED to the lab server on 2026-11-24: image `indiecampers/fleet:4.94.1-custom4` (recovery key card, Used by email order, theme + favicon, default host columns, name search, activity feed names). Lab config added for the recovery key card: `certs/escrow.pfx` mounted at `/fleet/escrow.pfx`, `CUSTOM_ESCROW_PFX_FILE` / `CUSTOM_ESCROW_PFX_PASSPHRASE` in `docker-compose.yml`, passphrase in `.env`. Backup taken first: `fleet-backup-pre-custom4.sql`; previous compose file kept as `docker-compose.yml.pre-custom4.bak`. Verified after deploy: healthy, escrow key loaded, tables present, theme and favicon served. UI click-through by the user still pending. Still not committed.
- Confluence docs (IT space, fleetdm folder) were UPDATED on 2026-11-24 to match `custom4`: 7 pages. Overview, integration (all 20 hooks as diffs), host display names, Used by email, BitLocker, plus two new ones: "Fleet - Recovery key card" and "Fleet - Look, branding and hosts table columns". Their code listings and diffs were generated from the repo at that point, so they go stale when the code changes; ask before updating them again.
  - FileVault (Mac part) postponed until a test Mac is available.
- DEPLOYED to the lab on 2026-11-24 (not committed): device groups (`groups`). First as `custom5`, then `indiecampers/fleet:4.94.1-custom6` (reworked UI + settled clean-up, both after the user's feedback). Hooks, tables, endpoints in `CUSTOM.md`. Backups: `fleet-backup-pre-custom5.sql`, `fleet-backup-pre-custom6.sql`; previous compose files kept as `docker-compose.yml.pre-custom5.bak` / `.pre-custom6.bak`. Verified after the custom6 deploy: healthy, four `custom_group*` tables, the user's 2 groups kept, escrow key loaded, `/groups` served. Confluence pages do not cover groups yet.
  - Decision 2026-11-24 (user chose "option B"): built on our OWN tables. Fleet's label targeting for policies is Premium-gated in core (`license.IsPremium` in `server/service/global_policies.go`) and was deliberately NOT switched on.
  - Rules: one group per host, assigned by hand (host page → Actions → Change group, or "Add devices" on the group). A policy can be in several groups; a policy in no group applies to everyone; hosts without a group get only those. Policy platform still applies, so one group (e.g. "Office devices") holds Macs and PCs. Scripts are not tied to groups.
  - How: two datastore hooks add our condition to the SQL that decides a host's policies (`policyQueriesForHostInScope`, `ListPoliciesForHost`). Fleet itself then discards results for out-of-group policies and removes stale stored results at the host's next report. We also remove them (through Fleet's datastore methods), but only once the assignments have been left alone for 15 minutes (`customGroupsSettleTime`, tracked in `custom_group_state`, checked every minute): the user ticked policies in a group and then added the device, and the immediate clean-up of the first version had wiped the device's passing results in between (shown as `---` until its next check-in). A host that changes group gets a refetch request.
  - UI rule from the user (2026-11-24): custom screens must use Fleet's own components so they look native: `TableContainer` for tables (border, rounded corners, count, controls on the right), `DropdownWrapper` for dropdowns (never a browser-native `<select>`), Fleet's page header layout (`vertical-page-layout`, `normalize-team-header`). Fleet's table CSS centres checkboxes and removes their label gap; override under our own class when a checkbox carries a label.
  - UI: "Groups" page in the top nav (`/groups`, `/groups/:id`: policies tick-list, devices), "Group" column in the hosts list, "Groups" column in the policies list, group name next to the host name, and "Change group" as the first entry of the host page's Actions dropdown (moved there on the user's request, 2026-11-24). Hosts list filter: search `group:<name>` (exact), linked from the Groups page and the column.
  - Safety rules: a group cannot be deleted while it has policies; unticking a policy's last group asks first ("would apply to every device").
  - Known limitations: the Group column cannot be sorted; changes reach devices at their next policy check (up to `osquery.policy_update_interval`, 1 h) unless refetched; no command-palette entry; counts on the Policies page lag until Fleet's hourly stats job.
  - Earlier note (superseded): groups were skipped because manual labels cover plain grouping; labels cannot scope policies in Fleet free.
- BUILT for Windows (2026-11-30; not on any device, not committed): our own tray app (`trayapp`). Hooks in `CUSTOM.md`, build steps in `custom/fleetd/README.md`.
  - What the user asked for: own icon (`custom/fleetd/tray-icon.png`, the orange company mark), menu = version line + "App catalog" (placeholder, does nothing yet); "My device" and "About Fleet" removed.
  - How: `menu.NewCustomFactory` wraps the tray factory (one hook in `orbit/cmd/desktop/desktop.go`); the icon is swapped by assigning Fleet's `iconDark` in our own `init()` (no hook). Only the tray app is ours; orbit and osquery stay Fleet's builds.
  - Delivery decision: installers with our tray app are built with `--disable-updates` (Fleet's agent would otherwise replace it with Fleet's own within minutes). Our own update server is NOT an option: `fleetctl updates` lives in `ee/fleetctl/`. `CUSTOM_FLEET_DESKTOP=<our build> ./build/fleetctl package ... --fleet-desktop --disable-updates` packs it (hook in `orbit/pkg/packaging/windows.go` and `macos.go`; refuses without `--disable-updates`). Needs OUR `fleetctl` build, not the stock one.
  - Verified: tests + linter; the tray app run on the lab PC against a stand-in server (icon and menu captured); a throwaway test installer contained exactly our exe and `ORBIT_DISABLE_UPDATES=true`.
  - Open: install on PC-1 (needs the real enrolment key, user's go-ahead); the agent self-update script for devices with updates off (Mac package has a built-in mode for it, Windows needs a scheduled-task hand-off, both untested); Mac build needs a Mac (`make desktop-app-tar-gz` is macOS-only) and the signing question; without "My device" in the tray, turning on MDM on a Mac needs another way to open the My device page.
  - Gotcha: never point a test tray app at the lab with a made-up device token. Fleet bans an address after repeated failed device requests, and behind Docker all devices share one address.
- DEPLOYED to the lab on 2026-11-30 (not committed): image `indiecampers/fleet:4.94.1-custom7` = the enroll secret decides the group (below) + removing the "Used by" email. Backup taken first: `fleet-backup-pre-custom7.sql`; previous compose file kept as `docker-compose.yml.pre-custom7.bak`. Verified after deploy: healthy, `custom_group_enroll_secrets` created, the user's 2 groups and their assignments intact, escrow key loaded, both new endpoints answer (401 without login), no errors in the log. Still open: the user's click-through, and no real device has enrolled with a linked secret yet. Confluence pages cover neither groups nor these two changes (the "Used by" page still says the email cannot be removed).
- DEPLOYED to the lab on 2026-11-30 (not committed): image `indiecampers/fleet:4.94.1-custom8`. Backup taken first: `fleet-backup-pre-custom8.sql`; previous compose file kept as `docker-compose.yml.pre-custom8.bak`. Verified after deploy: healthy, same row counts in our tables before and after, escrow key loaded, new endpoint answers (401 without login), no errors in the log. The user's click-through is pending. It contains:
  - Restart and Shut down in the host's Actions dropdown (`hostactions`), for macOS and Windows: after "Run script" and only where Fleet offers that; confirmation dialog; our endpoint passes a built-in script per platform to Fleet's own `RunHostScript`; one minute's delay with a warning to the user. Clicked through on a throwaway server (a simulated device got the run queued); the Windows scripts parse in real PowerShell, the Mac ones in `sh -n`. NOT run on a real device yet, and the Mac scripts are untested on a Mac.
  - Add hosts dialog (`addhosts`): the Windows tab shows our installer command (our `./build/fleetctl`, `CUSTOM_FLEET_DESKTOP=...`, `--disable-updates`, `--fleet-certificate`, `--outfile`), exactly the command that worked for the user. Build-machine paths are constants in `frontend/custom/AddHosts/installerCommand.tsx`. macOS, Linux, the Server option and the Advanced tab keep Fleet's command. Background: the user had built the agent from the dialog's stock command with the stock `C:\Tools\fleetctl.exe` and got Fleet's tray app.
  - The lab needs `--fleet-certificate=/mnt/c/Users/admin/fleet-deployment/rootCA.pem` in the installer command (without it the user got errors), and every installer needs `--enable-scripts` (the command first given to the user lacked it).
  - Group filter on the hosts page (`groups`), asked for by the user on 2026-11-30: a dropdown beside the status and label filters ("All groups", each group, "No group"). It drives the existing `group:<name>` host search; new: `group:` with no name lists the hosts in no group. The page now also follows a search changed in the address bar (hook `useHostSearchFromUrl` + a `key` on the table), which fixed group links clicked inside the list. Clicked through on a throwaway server in headless Edge. Limitation: cannot be combined with a text search.
  - Recovery key card (`recoverykeys`): its "no key" state now explains that a device deleted from Fleet and added again counts as new and needs the script run again. NOT built, on purpose: carrying the key over from the deleted record. I built it (matching on hardware UUID) and the security review rejected it: the UUID and serial are whatever the device reports, so a fake device claiming a deleted, for example stolen, laptop's identity would be offered its key. Do not rebuild that without a human check in the flow (idea: admin-only, explicit confirmation). A test (`TestCustomRecoveryKeysMySQL`) now asserts the returning device does NOT get the old key.
- Quick actions, the rest (asked 2026-11-30): the user also wants Lock, Reset (wipe) and Change password in the Actions dropdown, each for Mac and Windows. Restart and Shut down are built (above). Opinion given and accepted for those two: own buttons, not plain saved scripts. The other three are NOT built and wait for the user's decisions:
  - Checked in the code: Fleet's free core refuses Apple's `DeviceLock`, `EraseDevice` and `ClearPasscode` MDM commands unless Premium (`appleMDMPremiumCommands` in `server/service/mdm.go`, used by `enqueueAppleMDMCommand`), and `MDMAppleDeviceLock` / `MDMAppleEraseDevice` in core only return the licence error. So Lock and Reset on a Mac need that gate lifted (same kind of decision as the FileVault gate) or have no reliable script alternative. Fleet's own Windows lock/wipe scripts are in `ee/` (not usable); Windows needs our own.
  - Change password cannot be a plain script: it needs the account name, and script text and output are stored in Fleet's database, so the temporary password must be generated on the device and encrypted like recovery keys (feature 7).
- Lab incident 2026-11-30 (why the above): the user uninstalled the agent, deleted PC-1 from Fleet and enrolled it again. Fleet does NOT recognise a returning device: it is now host record 4 (records 1 and 2 are deleted). Lost with the old ID: the display name "PC-1" (shows `DESKTOP-B4DHO95` again), and the recovery key card was empty although both BitLocker policies pass (they check the device, not whether Fleet holds a key). The key from 2026-11-23 is still in `host_script_results` under deleted record 1 and still fits the disk (no script ran on the PC since), but the card only reads the current record: the BitLocker script has to be run again on record 4. Advice given: when reinstalling the agent, do not delete the host in Fleet; it then stays the same record and keeps its key, name and email. The key→group link worked on the lab (record 4 landed in group 1 by its enroll secret).
- The enroll secret decides the group (part of `groups`, in `custom7`). Hooks, table, endpoints in `CUSTOM.md`.
  - A group can be linked to one of Fleet's global enroll secrets (group page → Devices → "Enroll secret": Fleet's dropdown, secrets named by their first 6 characters, the full secret shown masked with Fleet's show/copy field). One secret per group, one group per secret. Groups list shows "Linked".
  - A device that enrolls with that secret is put in the group, but only if it is in no group at that moment (moving a device by hand is never undone by a re-enrollment). "No group" is not remembered: a device taken out of its group by hand goes back in if it ever enrolls again with the linked secret. Stricter alternative if the user wants it: assign only when the host row is new (`hostCreated` is available at both hook lines). Hooks in both enrollment paths (`EnrollOrbit`, `EnrollOsquery`).
  - Checked on a throwaway local server with simulated devices (osquery-perf, one run per secret): office and depot devices landed in their groups, the unlinked secret's device in none. Independent security review (fleet-security-auditor) found nothing serious; its small suggestions are in (id format check, no hash in logs, the enrollment step is not cancelled by a dropped connection).
  - `custom_group_enroll_secrets` stores the SHA-256 of the secret, not the secret. The link follows the secret's value: edit or delete the secret in Fleet (Hosts → Manage enroll secret) and the link is gone.
  - UI wording follows Fleet ("enroll secret"); the user says "enrollment key".
  - Workflow it enables: one installer per group and platform on the USB stick, each built with that group's secret.

## Build and verify

- Quick compile check: `go build ./cmd/fleet`
- Full build: `make generate` then `make fleet-static` (static-link warnings are expected).
- Image: `cp build/fleet tools/fleet-docker/ && docker build -t indiecampers/fleet:4.94.1-customN tools/fleet-docker && rm tools/fleet-docker/fleet` (bump N each build).
- The lab server (Docker Compose on the Windows side) is managed by the user; ask before deploying to it. Test on both a Mac and a Windows PC.
- Run `make generate`, `make fleet-static`, `golangci-lint`, `tsc` and Jest one at a time (Jest with `--maxWorkers=2`). The admin PC has 7.5 GB of memory in WSL and also runs the lab; running them together froze it on 2026-11-30 and the user had to restart it.
