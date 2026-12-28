# Plan: our own tray app in Flutter (App catalog)

Written 2026-12-21 in the Fleet fork's chat, to hand to a new chat that builds the app.
The design is already in Figma: ask the user for the link and build the screens from it
(Figma tools: `get_design_context` / `get_screenshot` per frame). This plan covers
everything around the screens.

## What we are building

- A desktop app for **macOS (main platform) and Windows**, written in Flutter, that
  **owns the tray icon** (Windows notification area / Mac menu bar).
- Clicking the icon opens **our own designed popup panel** next to the icon (like
  Docker Desktop, Dropbox or 1Password), not the system's plain menu. It hides again
  when the user clicks elsewhere.
- First content: the **App catalog** (what the current web page at
  `/device/<token>/apps` does today, see "Screens" below). Room for more later (device
  status, "Turn on MDM" on Mac).
- It replaces **Fleet Desktop** (Fleet's tray app). The agent installer will be built
  without Fleet Desktop, so there is only one icon: ours.
- It is **its own install package** (`.msi` on Windows, `.pkg` on Mac), not part of the
  agent's installer. Fleet installs it on every device after enrolment and updates it
  through our App catalog (server side, not in this chat: see the last section).

Decided with the user (2026-12-21):
- Not inside the agent installer: every UI change would mean reinstalling the agent on
  every device, and Macs have no agent uninstall protection yet.
- No change to the USB stick: IT installs the agent as today; the app arrives a few
  minutes later from Fleet.
- The server needs no changes for the app itself; it uses the endpoints the web page
  already uses.

## Where it lives and how it is built

- Its own folder and git repo, like `/home/indie/fleet-console`. Suggested: on the
  Windows side, `C:\Users\admin\<repo>` (= `/mnt/c/Users/admin/<repo>` from WSL),
  because **a Flutter Windows app can only be built on Windows** (Flutter for Windows +
  Visual Studio with "Desktop development with C++"); building from a `\\wsl$` path is
  slow and fragile. Run Windows builds from WSL with `cmd.exe /c "cd /d C:\... && flutter build windows"`
  or `powershell.exe`.
- **The Mac app can only be built on a Mac** (Xcode). There is no Mac yet; write the Mac
  parts so they compile, and mark them as not run.
- Check first whether Flutter and Visual Studio are installed on the Windows side; if
  not, tell the user what to install (don't install system software without asking).
- The admin PC has 7.5 GB in WSL and also runs the lab: one heavy job at a time (no
  builds and tests in parallel).
- Ask the user before every commit. Nothing goes to the lab without the user's go-ahead.

## How the app talks to Fleet

The app signs in **as the device**, with the device token, exactly like Fleet Desktop
and the current catalog web page. No user login.

### What the agent leaves on disk (checked in the agent's code, Fleet v4.94.1)

| What | Windows | Mac | Notes |
|---|---|---|---|
| Device token | `C:\Program Files\Orbit\identifier` | `/opt/orbit/identifier` | Plain text, readable by everyone. The agent **changes it from time to time**: read the file again before each request (it's tiny), never keep it for the app's lifetime. Missing file = agent not installed/not enrolled yet. |
| Fleet server address | Registry `HKLM\SYSTEM\CurrentControlSet\Services\Fleet osquery`, value `Environment` (multi-string), line `ORBIT_FLEET_URL=...` | `/Library/LaunchDaemons/com.fleetdm.orbit.plist`, `EnvironmentVariables` → `ORBIT_FLEET_URL` | Check on a real device that a standard user can read these. Fallback: a server address set at build time (`--dart-define`). |
| Server certificate (only when the installer was built with `--fleet-certificate`, as on the lab) | `C:\Program Files\Orbit\fleet.pem` | `/opt/orbit/fleet.pem` | The lab uses a self-signed certificate, so trust this file when it exists (in addition to the system's own). The lab's certificate is issued for the IP `192.168.5.68` only. |

### Endpoints (all under `<server>/api/latest/fleet`, token in the path)

Ours (the catalog):

- `GET /device/{token}/custom/apps` → `{ device_name, apps: [{ id, name, version, size, status, problem? }], cannot_install?, open_requests, max_requests }`
  - `status` is one of `available`, `installing`, `installed`, `failed` (`problem` says why it failed).
  - `cannot_install`, when present, is why nothing can be installed right now (show it, disable Install).
- `POST /device/{token}/custom/apps/{id}/install` → empty answer on success.
- `POST /device/{token}/custom/app_requests` with JSON `{ "name", "url", "reason" }`, all three required → empty answer. At most `max_requests` open per device (`open_requests` is how many are open).
- Errors come as Fleet's usual JSON: `{ "message": "...", "errors": [{ "name": "...", "reason": "..." }] }`. Show `reason`/`message` as plain text, never as HTML.

Fleet's own, useful later:

- `GET /device/{token}` → the device's details (name, MDM state, ...).
- `GET /device/{token}/mdm/apple/manual_enrollment_profile` → the Mac's enrolment profile (for a "Turn on MDM" button on Macs; the user then installs it in System Settings, which needs an admin password).

### Rules that matter (learned the hard way)

1. **Never retry with a refused token.** On `401` or `403`: read the token file once
   more; if the token there is different, try once with it; otherwise **stop asking
   the server** and show "Can't connect to Fleet, contact IT". Fleet shuts out an
   address after repeated failed device requests, and behind the office network (and
   behind Docker on the lab) **all devices share one address**: a looping app would
   lock out every device. Never point a test build at the lab with a made-up token.
2. Refresh like the web page does: every **5 seconds while any app is `installing`**,
   otherwise every **60 seconds**, and when the popup opens. Nothing while the popup has
   been closed for a long time is fine too (refresh on open).
3. A network error (server down, Wi-Fi off) is not a refusal: keep the last list on
   screen with a small "not up to date" note, and keep the normal refresh.
4. Installs run on the device as SYSTEM/root through the agent and can take minutes; the
   app only asks for them and follows the status.

## Screens (from Figma; what they must cover)

Same functions as the current web page:

- List of apps offered to this device: name, version, size; per app the button/state
  Install → Installing… → Installed, or "Failed – Try again" with the reason.
- `cannot_install` message when present (Install disabled).
- "Request an app": name, web address, why; all required; disabled with a note when
  `open_requests >= max_requests`.
- States: loading, empty catalog, offline/not up to date, token refused, agent missing.
- Follow the system's light/dark mode if the design has both.

## Tray and popup behaviour

Suggested packages (check they are maintained and work on both platforms):
`tray_manager` (icon, clicks, icon position), `window_manager` (borderless window,
no taskbar button, always on top, hide on losing focus, position), `screen_retriever`.

- Left click on the icon: show the popup next to the icon, or hide it if open.
  Right click: a small menu only if the design has one.
- Windows: the taskbar is usually at the bottom, so the popup goes above the icon,
  aligned to it, kept inside the screen's work area (taskbar can be on any side). New
  Windows versions hide new tray icons under the "^" arrow until the user pins them:
  nothing to do about it in the app, tell the user.
- Mac: the popup drops down below the menu bar icon. No Dock icon (`LSUIElement` = true
  in `Info.plist`), no app menu.
- One copy only: a second start must not add a second icon (single-instance check).
- The app keeps running in the background; closing the popup only hides it. Whether
  users can quit it is a design question for the user.

## Install packages

The package must be installable silently as SYSTEM/root by our App catalog's install
script, and Fleet's software inventory must see it under a stable name and version
(the catalog's version check and "Fleet updates it" use that).

### Windows (`.msi`)

- Built with WiX (or similar) from `flutter build windows` output (a folder: the `.exe`,
  `flutter_windows.dll`, plugin DLLs and `data\`).
- Installs for the whole machine to `C:\Program Files\<Company>\<App name>\`; shows in
  Programs and Features with the app's name and version (same version as `pubspec.yaml`).
- Fixed UpgradeCode, new ProductCode per version, major upgrade: a new version replaces
  the old one. Close the running app before replacing files.
- Starts at every sign-in for every user: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`.
- After install/upgrade (which runs as SYSTEM), start the app for whoever is signed in
  right now, not only at the next sign-in (for example a one-time scheduled task that
  runs as the interactive user).
- Unsigned for now: the catalog then needs "Allow a file without a vendor signature"
  ticked. A code-signing certificate can come later.

### Mac (`.pkg`)

- `/Applications/<App name>.app`, with `CFBundleShortVersionString` = the app's version.
- Starts at every sign-in and is restarted if it crashes: a LaunchAgent in
  `/Library/LaunchAgents/<bundle id>.plist` (`RunAtLoad`, `KeepAlive`).
- `postinstall`: start it for the user signed in now (`launchctl bootstrap gui/<uid> ...`);
  `preinstall` on upgrade: stop the running one (`launchctl bootout ...`).
- Signing: Developer ID Application (app) + Developer ID Installer (pkg) + notarization.
  The user is buying an Apple developer account; until then, build unsigned and mark it.

## Testing

- **A stand-in mode** (for example `--dart-define=DEMO=true`, or a small local stand-in
  server) with made-up answers for every state (installing, failed, cannot_install,
  request limit reached, refused, offline), so the UI work never talks to the lab.
- Widget tests for the states; unit tests for the API client, especially: a `401`/`403`
  stops all further requests; the token file is read again before a request.
- Real test, only with the user: install the `.msi` on the lab's Hyper-V VM
  (`DESKTOP-0AMTJLL`, has the agent and a real token), open the popup, install a catalog
  app, send a request. Never on a PC someone needs, never on the admin PC.

## Suggested order

1. Check the toolchain on the Windows side; create the project (Windows + macOS targets).
2. Tray icon + empty popup positioned correctly on Windows (show the user a screenshot).
3. Reading the agent's files (token, address, certificate) + API client with the rules
   above + stand-in mode.
4. Screens from Figma, all states, in stand-in mode.
5. Windows `.msi` (install, start at sign-in, start after install, upgrade over an older
   version, uninstall).
6. Mac parts written (LaunchAgent, pkg scripts, `Info.plist`), not run until there is a Mac.
7. Test on the lab VM with the user.

## Not in this chat (done in the Fleet fork, `/home/indie/fleet`)

These are needed before the app reaches devices by itself; the app can be built and
tested without them:

1. **"Required" tick box in the App catalog**: "install on every device it is offered
   to"; Fleet installs it where missing and puts it back if removed. Server
   (`server/service/custom_app_*.go`) + console screen.
2. **Agent installer without Fleet Desktop**: build without `--fleet-desktop` and
   without `CUSTOM_FLEET_DESKTOP`; update the installer command the console shows. Our
   Go tray hooks can then be retired later. `--disable-updates` was
   dropped on 2026-12-23: nothing needs it any more.
3. Done 2026-12-22 (needs image `custom17`): description, installed version and "update
   available" per app on the device endpoint.
4. Uninstall protection on Windows keeps reinstalling the agent only; the "Required"
   tick box covers the app.

## Open questions for the user

- App name, bundle id / company folder name, icon files (probably in Figma).
- Can users quit the app?
- Production server address (the lab is `https://192.168.5.68:1337`).
