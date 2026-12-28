# Plan: "Required" apps + agent installer without Fleet Desktop

Written 2026-12-21. Fleet-side pieces of the Flutter tray app plan
(`custom/tray-app-flutter-plan.md`); both work without the Flutter app existing.

## 1. "Required" tick box in the App catalog (DONE 2026-12-22, in `custom17`; rules: `CUSTOM.md`)

**What:** a per-app tick box "Required: install on every device it's offered to".
Fleet installs it on each such device that doesn't have it, and again if it goes
missing. Meant for our Flutter tray app first, works for any app (Slack, Chrome...).

**How (copy "Fleet updates it", which does the same for devices with an OLD version):**
- New column `custom_apps.required` (`TINYINT(1) NOT NULL DEFAULT 0`): in the
  `CREATE TABLE` and in the `customCoreEnsureColumns` list in
  `server/service/custom_app_catalog.go` (the lab already has the table).
- Accept it in the create/edit request next to `fleet_updates`, return it in the list.
- The background pass that runs `customAppUpdateBehind` (`custom_app_versions.go`):
  for required apps, also queue an install on devices that are offered the app (group +
  platform) and don't have it installed. Same safety rules as automatic updates: not in
  front of a live lock or open erase, skip devices that can't run scripts, at most 20
  per app per pass, don't retry the same device/version endlessly after a failure (an
  "App install failed" alert after the last try).
- "Installed" = what the catalog already uses (Fleet's inventory match, or our own
  install succeeded).
- Console (`/home/indie/fleet-console`): the tick box on the edit page next to "Fleet
  updates it" (`EditAppPage.tsx`, `appFields.ts`, `api/fleet.ts`), and a "Required" tag
  in the catalog list / app page.
- Tests: a MySQL test like `TestCustomAppFleetUpdatesMySQL` (offered + missing →
  queued; not offered, other platform, installed, locked, no scripts → not queued).
- `CUSTOM.md` ("appcatalog"): one paragraph.

## 2. Agent installer without Fleet Desktop (DONE 2026-12-22: command in the console, `custom/fleetd/README.md`)

**What:** the Flutter app replaces Fleet Desktop, so the agent installer must not have a
tray app at all (otherwise there are two icons).

- Build installers without `--fleet-desktop` and without `CUSTOM_FLEET_DESKTOP=...`.
  Keep `--enable-scripts` and `--fleet-certificate` (lab). No `--disable-updates` since
  2026-12-23: the agent updates itself.
- Check (read the agent code, no build needed): the device token file (`identifier`)
  is still written without Fleet Desktop. I checked on 2026-12-21: it is, `orbit.go`
  creates it unconditionally.
- Update the command in `custom/fleetd/README.md`. Fleet's "Add hosts" dialog
  (`frontend/custom/AddHosts/installerCommand.tsx`) still shows the old command: Fleet's
  dashboard isn't changed any more, so only note it (or show the command in the console
  if the user wants).
- Remind the user: after building, upload the new `.msi` under Settings → Agent
  protection, so uninstall protection puts back the version without Fleet Desktop.
- Not now: removing our Go tray hooks (`trayapp`).
  That is for later, once the Flutter app is on devices.

## Not verified / for the user

- Lab devices keep Fleet's tray icon until the new agent installer is run on them.
