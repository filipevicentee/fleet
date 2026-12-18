# Sets Windows' password rules for local accounts: at least 9 characters and
# "Password must meet complexity requirements". Runs as SYSTEM (Fleet script).
# Passwords that exist already are not touched: the rules count at the next change.
$ErrorActionPreference = 'Stop'
$MinLength = 9

$dir = Join-Path $env:ProgramData ('fleet-pwrules-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $inf = Join-Path $dir 'rules.inf'
    $db  = Join-Path $dir 'rules.sdb'
    @"
[Unicode]
Unicode=yes
[Version]
signature="`$CHICAGO`$"
Revision=1
[System Access]
MinimumPasswordLength = $MinLength
PasswordComplexity = 1
"@ | Set-Content -Path $inf -Encoding Unicode
    & "$env:SystemRoot\System32\secedit.exe" /configure /db $db /cfg $inf /areas SECURITYPOLICY /quiet
    if ($LASTEXITCODE -ne 0) { Write-Output "ERROR: secedit answered $LASTEXITCODE."; exit 1 }
}
finally { Remove-Item -Path $dir -Recurse -Force -ErrorAction SilentlyContinue }

Write-Output "Password rules set: at least $MinLength characters, complexity on."
exit 0
