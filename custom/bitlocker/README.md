# BitLocker + recovery keys (Windows)

CUSTOM: bitlocker, recoverykeys. Since 2026-12 the BitLocker script is **built into our
Fleet server** and keys are kept in **Fleet's own key store**. Nothing has to be uploaded
to Fleet by hand any more.

| Where | What it is |
|-------|------------|
| `server/service/custom_scripts/bitlocker-escrow.ps1` | The script the server runs on a device. Turns on BitLocker for `C:` (TPM, whole disk) and sends the recovery key to Fleet, **encrypted** to the escrow certificate. It only acts when something is wrong, and it removes nothing. |
| `server/service/custom_scripts/bitlocker-confirm.ps1` | The second script. Fleet runs it once it has stored a key: "Fleet holds key X". Only now the device removes its other recovery passwords and notes which key Fleet confirmed. |
| `server/service/custom_recovery_keys.go` | The key store, the card on the host page, the archive of deleted devices. |
| `server/service/custom_builtin_policies.go` | The two policies, "BitLocker is on (C:)" and "Recovery key is stored in Fleet (C:)", as a built-in set: turned on under Policies → Built-in policies (CUSTOM: builtinpolicies). |
| `fleet-bitlocker-recovery` | IT tool that reads a key **without** the Fleet server's help: for backups, and when the server is down. |
| `test_recovery.py` | Tests for the tool (`python3 custom/bitlocker/test_recovery.py`; throwaway key, fake Fleet API). |
| `../escrow/escrow.crt` | Public escrow certificate. Safe to share. |

Fleet's database only ever stores ciphertext. The private key (`escrow-private.key` /
`escrow.pfx`) and its passphrase live in the company password manager.
**If the private key is lost, every stored recovery key is lost with it**: keep two
copies (password manager + an offline copy).

Since 2026-11-23 the Fleet server is also given `escrow.pfx` and its passphrase, so that a
recovery key can be shown in Fleet's UI with one click. That was a deliberate trade:
whoever controls the Fleet server, or copies its configuration, can read every stored
recovery key. A leaked database or database backup alone still reveals nothing.
**The server now needs the key pair for the whole feature**: the built-in script encrypts
to the certificate of the key pair the server was given, and a key is only stored and
confirmed if the server can open it.

**Encryption strength:** Windows 11 (24H2+) starts encrypting the disk by itself during
first setup, with XTS-AES 128 (Microsoft's default). The strength can't be changed on an
encrypted drive, so those PCs stay on XTS-AES 128, which we accept. Only a drive that is
still fully decrypted when the script runs gets XTS-AES 256.

**Windows' own encryption is not protection.** Windows encrypts the used space but leaves
the disk key unprotected ("Protection Off") until protection is switched on, and never
does that by itself on a PC with local accounts. The script switches it on.

## How a key gets into Fleet

1. The escrow script runs on the device (because a policy failed, or from a button). If
   Fleet does not hold the device's key, it prints the key, encrypted. It does **not**
   remove any key yet.
2. The result arrives at the server. The key is taken out of it and stored in
   `custom_recovery_key_store`, still encrypted, but only if the server can open it and
   it was made in that very run: every run of the script carries a one-time value that
   must come back inside the encrypted part. (The escrow certificate is public, so
   without this anyone able to run a script could print a block copied from another
   device's script results and have it stored as that device's key.) For the same reason
   only runs of the built-in script count; the output of any other script is ignored.
3. The server queues the confirm script for that device: "Fleet holds key X, for the
   record you are enrolled as". The device then removes every other recovery password and
   writes a note in the registry (`HKLM\SOFTWARE\FleetCustom\RecoveryKey`).
4. The policy "Recovery key is stored in Fleet" reads that note and passes.

So a device never drops a key before Fleet has its replacement, and the policy is green
only when Fleet really holds the key.

The script does nothing when everything is in order: a new key is only made when the
device has none of ours, or when you click **Replace key**.

## One-time setup in Fleet

1. **Server:** the escrow key pair (see "Server setup" below).
2. **Policies:** Policies → **Built-in policies** → turn **BitLocker** on. That makes both
   policies and sets what they do on failure: run **BitLocker: turn on and store the
   recovery key**, one attempt, then notify; a device is judged again **1 day** after the
   script for "BitLocker is on" (a first encryption takes hours) and **1 hour** after it
   for "Recovery key is stored in Fleet". If policies with these names were added by hand
   before, they are taken over as they are, with their results, groups and "On failure"
   settings. Delete the earlier "BitLocker key protectors are ours (C:)" policy if it is
   still there: the second policy covers it.
3. **Groups:** a policy in no group applies to every device. To limit the two policies,
   tick them in a group (Groups page).
4. **Old script:** delete `bitlocker-escrow.ps1` under Controls → Scripts if it is still
   there. It is the first version (it replaced the key on every run, and removed the old
   one before Fleet had the new one). Keys it sends are no longer taken into the store.

From then on a new Windows PC needs nothing: it fails "Recovery key is stored in Fleet" at
its first check-in, the script runs, the key is stored and confirmed.

## The card on a device's page

"BitLocker recovery key" (code: `frontend/custom/RecoveryKeyCard/`).

- The key is blurred. **Show key** reveals it for 60 seconds, **Copy key** copies it
  without showing it. What is blurred is a placeholder: the real key is fetched on a click.
- Admins and maintainers can reveal (the same people who can run a script on the host).
  Observers see the key ID, when it was stored and who last viewed it, but no buttons.
- Every reveal is recorded in `custom_recovery_key_views`, written to the server log, and
  listed on the Notifications page ("Recovery key shown"). If the record can't be written,
  the key is not returned.
- **Replace key**: after a key was used or given to someone. The device makes a new key
  and sends it; the old key keeps working until Fleet has confirmed the new one. In
  between the card shows both keys, each with its ID. The BitLocker recovery screen shows
  the ID of the key it asks for.
- **Turn on BitLocker and store the key**: shown when Fleet holds no key for the device.
  It runs the same built-in script.

## Deleted devices: the archive

When a device is deleted from Fleet, its key stays in the store. A device that is added
again is a **new device** to Fleet and is never given the old key by itself: the hardware
ID and serial number that would link the two are whatever the device reports, so a fake
device could ask for a stolen laptop's key. (Its script simply sends the key again, to the
new record.)

Admins find the keys of deleted devices at **`/recovery-keys/archive`** (linked from every
BitLocker recovery key card): search by serial number, device name or key ID, then
**Show key**. It asks first, and the reveal is recorded like every other.

Better still: when reinstalling the agent on a device, do not delete the device in Fleet.
It then stays the same record and keeps its key, name and email.

## Server setup

Give the Fleet server the key pair through two environment variables.

```yaml
# docker-compose.yml, service "fleet"
    environment:
      - CUSTOM_ESCROW_PFX_FILE=/fleet/escrow.pfx
      - CUSTOM_ESCROW_PFX_PASSPHRASE=${CUSTOM_ESCROW_PFX_PASSPHRASE}   # value in .env
    volumes:
      - ./certs/escrow.pfx:/fleet/escrow.pfx:ro
```

At startup the server logs `custom recovery keys: escrow key loaded`. Without the key pair
the built-in script cannot run and nothing is stored or shown: a key the server cannot
open is never accepted.

## Getting a key without the Fleet server

```bash
export FLEET_URL=https://<fleet-server>:1337
export FLEET_API_TOKEN=<token>        # My account → Get API token (or an API-only user)
export ESCROW_KEY=/path/to/escrow-private.key
custom/bitlocker/fleet-bitlocker-recovery DESKTOP-ABC123 --cacert /path/to/rootCA.pem
```

`HOST` can be the Fleet host ID, hostname, serial number, UUID or display name. The tool
asks for the key passphrase. Compare the "Recovery key ID" with the ID shown on the
BitLocker recovery screen before reading out the password. Without API access, copy the
script output from the Fleet UI into a file and use `--from-file`.

The tool reads the script results Fleet keeps (the runs of "BitLocker: turn on and store
the recovery key", and of the earlier hand-uploaded `bitlocker-escrow.ps1`). While a key
is being replaced it shows the newest one; the card in Fleet shows both.

## Backing up the encrypted keys

```bash
custom/bitlocker/fleet-bitlocker-recovery --backup /path/to/backup-folder --cacert /path/to/rootCA.pem
```

- Needs `FLEET_URL` and `FLEET_API_TOKEN`, but **not** the private key: the files are
  the same ciphertext Fleet stores, so the folder can live on any drive or share.
- One file per host and key: `<hostname>_<serial>_<first 8 characters of the key ID>.txt`.
  Decrypt one with `--from-file`.
- It lists every Windows host that has no key in its script results and exits with code 3
  if there are any, so it doubles as a check.
- A database backup also contains every key (in `custom_recovery_key_store`), as ciphertext.

## Testing the scripts

`go test ./server/service/ -run TestCustomBitLockerScriptsInPowerShell` runs both scripts
in real Windows PowerShell 5.1 against a pretend disk (the BitLocker commands are replaced by
stand-ins; nothing on the machine is touched). It runs on Windows, and on WSL through
`powershell.exe`; elsewhere it is skipped.

## Recovery test (do this before trusting it, and after every Fleet update)

On a test PC whose key is stored and confirmed (both policies pass):

1. As admin: `manage-bde -forcerecovery C:` then restart. (This also removes the TPM
   protector, like a real recovery situation.)
2. The recovery screen shows a key ID. Open the device's page in Fleet, check the ID
   matches, **Show key**, type the password. Windows must boot.
3. "Recovery key is stored in Fleet" now fails (no TPM protector): the built-in script
   runs by itself and puts the TPM protector back. Then use **Replace key**, because the
   key was used.
4. Both policies pass again, and the card shows a new key ID.
