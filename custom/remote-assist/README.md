# Remote assist: the go-between

Windows Firewall keeps a browser and a device from reaching each other directly, also inside
the office, so remote assist needs a go-between (a "relay", coturn). It passes on encrypted
packets and cannot read them. `docker-compose.yml` here is the tested one, with its version
pinned. It is a project of its own, so it can be started and updated without touching Fleet.

## Setting it up

1. Make a secret (`openssl rand -hex 32`) and put it in Fleet's `.env` as
   `CUSTOM_ASSIST_TURN_SECRET`.
2. Give Fleet's `fleet` service these two, with the address of the PC that runs the go-between:

   ```yaml
         - CUSTOM_ASSIST_TURN_URLS=turn:192.168.5.68:3478?transport=udp,turn:192.168.5.68:3478?transport=tcp
         - CUSTOM_ASSIST_TURN_SECRET=${CUSTOM_ASSIST_TURN_SECRET:?}
   ```

3. Start the go-between with the same `.env`:
   `docker compose --env-file <Fleet's .env> -f docker-compose.yml up -d`
4. Start Fleet again. Its log says `remote assist: relay set`.

Devices and admins must be able to reach that address on port 3478 (UDP and TCP).

## Good to know

- Keep the two `peer-ip` options: both sides use this go-between, so it only ever has to talk to
  itself. Without them, anybody with a sign-in could reach the rest of the network through it.
- `CONFIG: Unknown argument:` with nothing behind it is in the log at every start, whatever the
  options. It means nothing.
- `--no-dtls` and `--no-cli` no longer exist in coturn; with them it prints its help and stops.
