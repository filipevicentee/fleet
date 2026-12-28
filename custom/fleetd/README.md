# The agent installer (fleetd)

## Windows: the agent without a tray app (since 2026-12-22)

The tray icon on devices is **Indie Services**, our own app (Flutter, its own repo). Fleet
installs it from the App catalog ("Required"), so the agent installer carries only the agent
(orbit) and osquery, no Fleet Desktop. The agent still writes and renews the device's token
file (`C:\Program Files\Orbit\identifier`), which Indie Services signs in with.

fleet-console → Settings → Enroll shows the command with the enroll secret filled in (the
secret decides the group). Run it in WSL, in this folder, with Docker running:

    ./build/fleetctl package --type=msi --enable-scripts \
      --fleet-url=https://<fleet server> --enroll-secret=<key> \
      --fleet-certificate=<root CA .pem, needed for the lab> \
      --outfile <where the installer goes>

- Install it over an existing agent: it upgrades in place, the device stays enrolled, and
  Fleet's tray icon goes.
- Upload the new `.msi` under Settings → Agent protection as well. Otherwise a device whose
  agent was removed gets the old one back, with Fleet's tray app.
- The agent keeps itself up to date (since 2026-12-23): every 15 minutes it asks Fleet's own
  update server (`https://updates.fleetdm.com`, so devices must be able to reach it) for a
  newer agent and osquery. Installers were built with `--disable-updates` before, which our
  own build of Fleet Desktop (below) needed. The switch is in the installer, so a device that
  has such an agent only starts updating once the new installer has been run over it.

Everything below is about our own build of Fleet Desktop, which Windows installers no longer
carry. Macs still get Fleet's own tray app until Indie Services runs there.

## Our own build of Fleet Desktop (no longer in installers)

CUSTOM: trayapp. The agent on devices has three parts: the agent itself (orbit), osquery and
the tray app ("Fleet Desktop"). Only the tray app is ours: own icon, and a menu with just the
version line and "App catalog" (placeholder, does nothing yet). The agent and osquery are
Fleet's unchanged builds.

### Why installers are built with updates off

Fleet's agent compares its three parts with Fleet's update server every 15 minutes and
replaces anything that differs, so it would swap our tray app for Fleet's. Running our own
update server is not an option (that tooling is in `ee/`). So installers carrying our tray
app are built with `--disable-updates`: a device keeps the versions it was installed with
until we push a new installer. `fleetctl` refuses to pack our tray app without that flag.

### Build the tray app

Windows, from this repository on Linux/WSL (version = the agent version of this release,
top of `orbit/CHANGELOG.md`):

    go run ./orbit/tools/build/build-windows.go -version 1.61.0 -icon custom_tray.ico \
      -input ./orbit/cmd/desktop -output build/custom/fleet-desktop.exe

macOS, only on a Mac (not done yet, no test Mac):

    FLEET_DESKTOP_VERSION=1.61.0 make desktop-app-tar-gz     # gives desktop.app.tar.gz

Fleet signs its own Mac build with its Apple developer certificate. Ours is unsigned unless
we get one; whether macOS runs it as is has to be checked on the test Mac. On the Mac menu
bar the icon is drawn in one colour (Fleet sets it as a "template" icon).

### Build an installer with it

Needs our own `fleetctl` (the stock one does not know `CUSTOM_FLEET_DESKTOP`) and Docker:

    go build -o build/fleetctl ./cmd/fleetctl

    CUSTOM_FLEET_DESKTOP=build/custom/fleet-desktop.exe ./build/fleetctl package --type=msi \
      --enable-scripts --fleet-desktop --disable-updates \
      --fleet-url=https://<fleet server> --enroll-secret=<key> \
      --fleet-certificate=<root CA .pem, needed for the lab> \
      --outfile <where the installer goes>

For a Mac use `--type=pkg` and point `CUSTOM_FLEET_DESKTOP` at `desktop.app.tar.gz`.

`--enable-scripts` belongs in every installer (Fleet's own Add hosts command has it):
without it the agent refuses to run scripts, and the BitLocker script is one.

Fleet's own Add hosts dialog (Hosts → Add hosts → Windows) still shows this command,
with the server's address and the enroll secret filled in. The certificate and output
paths it shows are set in `frontend/custom/AddHosts/installerCommand.tsx`.

Installing it over an existing agent upgrades in place; the device stays enrolled.

### Change the icon

Replace `tray-icon.png` (transparent background) and run:

    go run custom/fleetd/make_tray_icons.go

It writes `orbit/cmd/desktop/custom_tray.ico` and `custom_tray.png`. Then rebuild the tray app.

### Look at it without a device

`fleet-desktop.exe` runs on any Windows PC if it is given a server address and a token file
(`FLEET_DESKTOP_FLEET_URL`, `FLEET_DESKTOP_DEVICE_IDENTIFIER_PATH`). Do not point it at a real
Fleet server with a made-up token: the server bans an address after repeated failed device
requests, and behind Docker every device shares one address. Use a stand-in that answers
`HEAD /api/fleet/device/ping` with 200 and `GET /api/latest/fleet/device/<token>/desktop`
with 402 (what the free tier answers).

### Tests

    go test ./orbit/cmd/desktop/... ./orbit/pkg/packaging/ -run 'TestCustom'
