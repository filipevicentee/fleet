# Test fixtures for custom_recovery_keys_test.go

CUSTOM: recoverykeys. A throwaway key pair that protects nothing.

- `escrow-test.pfx`: made with the same OpenSSL commands as the real escrow key pair
  (passphrase `fixture-passphrase`).
- `escrow-output.txt`: output in the shape `bitlocker-escrow.ps1` prints, with the CMS
  block produced by the script's own `Protect-ForEscrow` on Windows PowerShell 5.1.

They prove the Go code reads the formats the real tools write.
