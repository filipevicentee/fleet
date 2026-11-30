# CUSTOM: tools. Used to check UI changes on a throwaway local server (see "Local preview recipe" in CLAUDE.md).
# Takes screenshots of a local Fleet dev server with headless Edge over the DevTools protocol.
# Usage: shots.ps1 -BaseUrl http://localhost:8081 -TokenFile <file> -OutDir <dir> -PlanFile <json>
# Plan: [{ "name": "hosts", "path": "/hosts/manage", "theme": "light", "height": 1000, "wait": 5, "js": "" }]
param(
    [Parameter(Mandatory = $true)][string]$BaseUrl,
    [Parameter(Mandatory = $true)][string]$TokenFile,
    [Parameter(Mandatory = $true)][string]$OutDir,
    [Parameter(Mandatory = $true)][string]$PlanFile
)
$ErrorActionPreference = 'Stop'
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$port = 9333
$profileDir = Join-Path $env:TEMP ('fleet-preview-' + [guid]::NewGuid().ToString('N'))
$token = (Get-Content -Raw $TokenFile).Trim()
$plan = Get-Content -Raw $PlanFile | ConvertFrom-Json

$proc = Start-Process -FilePath $edge -PassThru -ArgumentList @(
    '--headless=new', "--remote-debugging-port=$port", "--user-data-dir=$profileDir",
    '--window-size=1440,1000', '--hide-scrollbars', '--no-first-run', '--disable-gpu', 'about:blank')
try {
    $targets = $null
    for ($i = 0; $i -lt 60; $i++) {
        try { $targets = Invoke-RestMethod "http://127.0.0.1:$port/json" -TimeoutSec 2; if ($targets) { break } } catch { Start-Sleep -Milliseconds 500 }
    }
    $page = @($targets | Where-Object { $_.type -eq 'page' })[0]
    if (-not $page) { throw 'no page target found' }
    $ws = New-Object System.Net.WebSockets.ClientWebSocket
    $ws.ConnectAsync([Uri]$page.webSocketDebuggerUrl, [Threading.CancellationToken]::None).Wait()

    $script:nextId = 0
    function Invoke-Cdp([string]$Method, $Params = @{}) {
        $script:nextId++
        $id = $script:nextId
        $json = (@{ id = $id; method = $Method; params = $Params } | ConvertTo-Json -Depth 20 -Compress)
        $bytes = [Text.Encoding]::UTF8.GetBytes($json)
        $out = New-Object 'System.ArraySegment[byte]' -ArgumentList @(, $bytes)
        $ws.SendAsync($out, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, [Threading.CancellationToken]::None).Wait()
        $buf = New-Object byte[] 262144
        while ($true) {
            $ms = New-Object System.IO.MemoryStream
            do {
                $seg = New-Object 'System.ArraySegment[byte]' -ArgumentList @(, $buf)
                $res = $ws.ReceiveAsync($seg, [Threading.CancellationToken]::None).Result
                $ms.Write($buf, 0, $res.Count)
            } while (-not $res.EndOfMessage)
            $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
            if ($text -match ('^\{"id":' + $id + '[,}]')) { return $text }
        }
    }

    $null = Invoke-Cdp 'Page.enable'
    $null = Invoke-Cdp 'Network.enable'
    foreach ($shot in $plan) {
        $height = if ($shot.height) { [int]$shot.height } else { 1000 }
        $wait = if ($shot.wait) { [int]$shot.wait } else { 5 }
        $null = Invoke-Cdp 'Emulation.setDeviceMetricsOverride' @{ width = 1440; height = $height; deviceScaleFactor = 1; mobile = $false }
        if ($shot.loggedOut) {
            $null = Invoke-Cdp 'Network.clearBrowserCookies'
        } else {
            $null = Invoke-Cdp 'Network.setCookie' @{ name = 'token'; value = $token; url = $BaseUrl }
        }
        # The theme is read from localStorage at load, so set it on this origin first.
        $null = Invoke-Cdp 'Page.navigate' @{ url = "$BaseUrl/404-preview-bootstrap" }
        Start-Sleep -Milliseconds 1500
        $theme = if ($shot.theme) { $shot.theme } else { 'light' }
        $null = Invoke-Cdp 'Runtime.evaluate' @{ expression = "localStorage.setItem('fleet-theme', '$theme')" }
        $null = Invoke-Cdp 'Page.navigate' @{ url = ($BaseUrl + $shot.path) }
        Start-Sleep -Seconds $wait
        if ($shot.js) {
            $null = Invoke-Cdp 'Runtime.evaluate' @{ expression = $shot.js; awaitPromise = $true }
            Start-Sleep -Seconds 2
        }
        $resp = Invoke-Cdp 'Page.captureScreenshot' @{ format = 'png' }
        if ($resp -match '"data":"([A-Za-z0-9+/=]+)"') {
            $file = Join-Path $OutDir ($shot.name + '.png')
            [IO.File]::WriteAllBytes($file, [Convert]::FromBase64String($Matches[1]))
            "saved $($shot.name).png"
        } else {
            "FAILED $($shot.name): " + $resp.Substring(0, [Math]::Min(200, $resp.Length))
        }
    }
    try { $null = Invoke-Cdp 'Browser.close' } catch { }
} finally {
    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 800
    Remove-Item -Recurse -Force $profileDir -ErrorAction SilentlyContinue
}
