# BitLocker + recovery key escrow (Windows)

CUSTOM: bitlocker. Built entirely on Fleet free features (scripts, policies, REST API);
no changes to Fleet's code.

| File | What it is |
|------|------------|
| `bitlocker-escrow.ps1` | Fleet script. Turns on BitLocker for `C:` (TPM, whole disk), adds a new recovery password, prints it **encrypted** to our escrow certificate, then removes older recovery passwords. Every run rotates the key. |
| `bitlocker-policies.yml` | Two policies: "BitLocker is on (C:)" and "BitLocker key protectors are ours (C:)". |
| `fleet-bitlocker-recovery` | IT tool: fetches a host's newest escrowed key from Fleet and decrypts it locally. Also backs up all encrypted keys to files. |
| `test_recovery.py` | Tests for the tool (`python3 custom/bitlocker/test_recovery.py`; throwaway key, fake Fleet API). |
| `../escrow/escrow.crt` | Public escrow certificate (embedded in the script). Safe to share. |

Fleet's database only ever stores ciphertext. The private key (`escrow-private.key` /
`escrow.pfx`) and its passphrase live in the company password manager.
**If the private key is lost, every escrowed recovery key is lost with it** — keep two
copies (password manager + an offline copy).

Since 2026-11-23 the Fleet server is also given `escrow.pfx` and its passphrase, so that a
recovery key can be shown in Fleet's UI with one click (see "Showing a key in Fleet's UI").
That was a deliberate trade: whoever controls the Fleet server, or copies its configuration,
can now read every escrowed recovery key. A leaked database or database backup alone still
reveals nothing.

**Encryption strength:** Windows 11 (24H2+) starts encrypting the disk by itself during
first setup, with XTS-AES 128 (Microsoft's default). The strength can't be changed on an
encrypted drive, so those PCs stay on XTS-AES 128, which we accept. Only a drive that is
still fully decrypted when the script runs gets XTS-AES 256.

**Windows' own encryption is not protection.** Windows encrypts the used space but leaves
the disk key unprotected ("Protection Off") until protection is switched on, and never
does that by itself on a PC with local accounts. The script switches it on, after adding
the TPM protector and escrowing the recovery password. Verified on the first test PC.

## One-time setup in Fleet

1. **Upload the script:** Controls → Scripts → Add script → `bitlocker-escrow.ps1`.
   Keep the file name; the recovery tool looks for it.
2. **Add the policies:** `fleetctl apply -f custom/bitlocker/bitlocker-policies.yml`, or
   paste each query in Policies → Add policy (platform Windows).

## Turning BitLocker on

- One PC: host page → Actions → Run script → `bitlocker-escrow.ps1`.
- Many PCs: Hosts page → select the hosts → Run script → `bitlocker-escrow.ps1` (batch run is free).
- Check the output (host page → Activity → the script run): it must start with
  `FLEET-BITLOCKER-ESCROW v1`, contain a `-----BEGIN CMS-----` block and end with a
  `status:` line. No plaintext password ever appears there.
- The goal is `protection=On` in the status line and both policies passing. If the drive
  was still encrypting when the script ran, the status line says `protection=Off`: wait
  for the encryption to finish, and if "BitLocker is on" still fails then, run the script
  again (switching protection on while a drive is still encrypting is untested).
- Encryption runs in the background and can take hours; users can keep working. Keep
  laptops plugged in: on battery it stalls (seen on the first test PC).

Fleet free can't run scripts automatically when a policy fails (Premium), so for now IT
runs the script at setup. Auto-remediation (feature 11) can automate it later.

## Showing a key in Fleet's UI

A Windows host's page has a "BitLocker recovery key" card (code: `server/service/custom_recovery_keys.go`,
`frontend/custom/RecoveryKeyCard/`).

- The key is blurred. **Show key** reveals it for 60 seconds, **Copy key** copies it without
  showing it. What is blurred is a placeholder: the real key is fetched only on a click.
- Admins and maintainers can reveal (the same people who can run a script on the host).
  Observers see the key ID, when it was escrowed and who last viewed it, but no buttons.
- Every reveal is recorded in `custom_recovery_key_views` (host, key ID, user, time) and
  written to the server log. If the record can't be written, the key is not returned.
- The card shows the newest key the host escrowed, found by the `FLEET-BITLOCKER-ESCROW v1`
  marker in the host's stored script outputs.

Server setup (once): give the Fleet server the key pair through two environment variables.

```yaml
# docker-compose.yml, service "fleet"
    environment:
      - CUSTOM_ESCROW_PFX_FILE=/fleet/escrow.pfx
      - CUSTOM_ESCROW_PFX_PASSPHRASE=${CUSTOM_ESCROW_PFX_PASSPHRASE}   # value in .env
    volumes:
      - ./certs/escrow.pfx:/fleet/escrow.pfx:ro
```

Without them the card still shows the key's status, and says it can't reveal the key.
At startup the server logs `custom recovery keys: escrow key loaded`.

The command-line tool below keeps working and is still needed for backups, for hosts
deleted from Fleet, and when the Fleet server is down.

## Getting a recovery key

```bash
export FLEET_URL=https://<fleet-server>:1337
export FLEET_API_TOKEN=<token>        # My account → Get API token (or an API-only user)
export ESCROW_KEY=/path/to/escrow-private.key
custom/bitlocker/fleet-bitlocker-recovery DESKTOP-ABC123 --cacert /path/to/rootCA.pem
```

`HOST` can be the Fleet host ID, hostname, serial number, UUID or display name. The tool asks for the
key passphrase. Compare the "Recovery key ID" with the ID shown on the BitLocker recovery
screen before reading out the password. Without API access, copy the script output from
the Fleet UI into a file and use `--from-file`.

**After a recovery password has been used, run the script on that PC again** so the used
key is replaced by a new escrowed one.

## Backing up the encrypted keys

Fleet's database is the only place the escrowed keys live, and a key can only be looked
up while its host still exists in Fleet. Keep an independent copy:

```bash
custom/bitlocker/fleet-bitlocker-recovery --backup /path/to/backup-folder --cacert /path/to/rootCA.pem
```

- Needs `FLEET_URL` and `FLEET_API_TOKEN`, but **not** the private key: the files are
  the same ciphertext Fleet stores, so the folder can live on any drive or share.
- One file per host and key: `<hostname>_<serial>_<first 8 characters of the key ID>.txt`.
  The key ID is what the BitLocker recovery screen shows, so the right file can be found
  from the screen alone. Decrypt one with `--from-file`.
- It lists every Windows host that has no escrowed key and exits with code 3 if there
  are any, so it doubles as a check.
- Run it regularly (for example weekly) and **always before deleting a host from Fleet**.

## Recovery test (do this before trusting it, and after every Fleet update)

On a test PC, after the script ran and the output looks right:

1. As admin: `manage-bde -forcerecovery C:` then restart. (This also removes the TPM
   protector, like a real recovery situation.)
2. The recovery screen shows a key ID. Run the recovery tool, check the ID matches, type
   the password. Windows must boot.
3. Run the script again from Fleet: it re-adds the TPM protector and rotates the key.
   Both policies should pass again.
