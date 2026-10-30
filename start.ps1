<#
    WARDEN — start the entire app on Windows.

        .\start.ps1              start everything (foreground; Ctrl-C stops it)
        .\start.ps1 stop         stop the running instance
        .\start.ps1 status       show what is up, and where
        .\start.ps1 restart      stop, then start

    Starts two things and keeps them together:
      1. endpoint — the Python analysis service that produces verdicts
      2. agent    — capture, enforcement, dashboard, proxy, DNS  (warden.exe)

    The blocking layers (hosts, DNS, proxy, extension) work from the block list
    alone. The endpoint adds verdicts: analysis, popups and the model. Without
    Python, blocking still works and only the analysis is missing.

    Port 53 (system-wide DNS) needs an elevated shell. This script does NOT
    silently escalate: without Administrator it binds an unprivileged port and
    tells you the one command that changes that.

    Overrides:
      -EndpointPort 8787   -DashboardPort 8788   -ProxyPort 8899   -DnsPort 5354
      -DataDir <path>      -ConfigPath <path>    -Secret <hex>
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Command = 'start',

    [int]$EndpointPort  = 8787,
    [int]$DashboardPort = 8788,
    [int]$ProxyPort     = 8899,
    [int]$DnsPort       = 0,          # 0 = decide from elevation (53 or 5354)
    [string]$DataDir    = '',
    [string]$ConfigPath = '',
    [string]$Secret     = ''
)

$ErrorActionPreference = 'Stop'

# $PSScriptRoot, not $MyInvocation.MyCommand.Path: the latter is null in some
# invocation forms (and always under -File here), which made $Root null and the
# whole script die on its first Join-Path. Running it caught what parsing did not.
$Root    = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$RunDir  = Join-Path $Root '.run'
$LogDir  = Join-Path $RunDir 'logs'
$PidFile = Join-Path $RunDir 'pids.json'

# Search order matters: 'dist' is the shipped layout (what you copy to a Windows
# box), the rust target dirs are development builds. Without 'dist' first, a
# copied dist\warden.exe was never found and start.ps1 refused to run.
$Bin = ''
foreach ($cand in @(
    (Join-Path $Root 'dist\warden.exe'),
    (Join-Path $Root 'rust\target\x86_64-pc-windows-gnu\release\warden.exe'),
    (Join-Path $Root 'rust\target\release\warden.exe'),
    (Join-Path $Root 'warden.exe')
)) {
    if (Test-Path $cand) { $Bin = $cand; break }
}
if (-not $Bin) { $Bin = Join-Path $Root 'dist\warden.exe' }   # for the error message

$IsAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $IsAdmin = ([Security.Principal.WindowsPrincipal]$id).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { $IsAdmin = $false }

if ($DnsPort -eq 0) { $DnsPort = if ($IsAdmin) { 53 } else { 5354 } }

if ([string]::IsNullOrWhiteSpace($DataDir)) {
    # Chain the fallbacks explicitly. On Windows LOCALAPPDATA is always set, but a
    # single if/else left $base null when neither existed, and Join-Path then died
    # with "Cannot bind argument to parameter 'Path' because it is null".
    $base = $env:LOCALAPPDATA
    if ([string]::IsNullOrWhiteSpace($base)) { $base = $env:TEMP }
    if ([string]::IsNullOrWhiteSpace($base)) { $base = [IO.Path]::GetTempPath() }
    $DataDir = Join-Path $base 'Warden'
}
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path $RunDir 'cfg\config.toml'
}

# --------------------------------------------------------------------------- #
# output
# --------------------------------------------------------------------------- #
function Write-Step  { param([string]$m) Write-Host ''; Write-Host $m -ForegroundColor White }
function Write-Ok    { param([string]$m) Write-Host "  [ok] $m" -ForegroundColor Green }
function Write-Warn  { param([string]$m) Write-Host "  [!!] $m" -ForegroundColor Yellow }
function Write-Bad   { param([string]$m) Write-Host "  [xx] $m" -ForegroundColor Red }
function Write-Info  { param([string]$m) Write-Host "       $m" -ForegroundColor DarkGray }

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
function Get-PortOwner {
    param([int]$Port, [string]$Protocol = 'TCP')
    try {
        if ($Protocol -eq 'UDP') {
            $e = Get-NetUDPEndpoint -LocalPort $Port -ErrorAction Stop | Select-Object -First 1
        } else {
            $e = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction Stop |
                 Select-Object -First 1
        }
        if ($e) { return [int]$e.OwningProcess }
    } catch { }
    return 0
}

# Only ever true for OUR processes. A bare port check would both misreport and,
# worse, let 'stop' kill an unrelated program that happens to hold the port.
function Test-Ours {
    param([int]$ProcId)
    if ($ProcId -le 0) { return $false }
    try {
        $p = Get-Process -Id $ProcId -ErrorAction Stop
        $path = $p.Path
        if ($path -and ($path -like '*warden*')) { return $true }
        # The endpoint runs as python.exe, so the name alone is not enough.
        $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId" -ErrorAction Stop).CommandLine
        if ($cmd -and ($cmd -like '*endpoint.server*' -or $cmd -like '*endpoint/server*')) { return $true }
    } catch { }
    return $false
}

function Get-OurPortOwner {
    param([int]$Port, [string]$Protocol = 'TCP')
    $owner = Get-PortOwner -Port $Port -Protocol $Protocol
    if (Test-Ours -ProcId $owner) { return $owner }
    return 0
}

function Test-PortFree {
    param([int]$Port, [string]$Protocol = 'TCP')
    return ((Get-PortOwner -Port $Port -Protocol $Protocol) -eq 0)
}

function Wait-Http {
    param([string]$Url, [int]$Seconds = 10)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        try {
            $r = Invoke-WebRequest -Uri $Url -TimeoutSec 2 -UseBasicParsing
            if ($r.StatusCode -ge 200) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Read-Pids {
    if (Test-Path $PidFile) {
        try { return Get-Content $PidFile -Raw | ConvertFrom-Json } catch { }
    }
    return $null
}

function Test-Alive {
    param([int]$ProcId)
    if ($ProcId -le 0) { return $false }
    try { $null = Get-Process -Id $ProcId -ErrorAction Stop; return $true } catch { return $false }
}

# --------------------------------------------------------------------------- #
# stop
# --------------------------------------------------------------------------- #
function Invoke-Stop {
    Write-Step 'Stopping WARDEN'
    $stopped = $false
    $pids = Read-Pids
    foreach ($name in @('agent_pid', 'endpoint_pid')) {
        $procId = 0
        if ($pids -and $pids.PSObject.Properties.Name -contains $name) { $procId = [int]$pids.$name }
        if (Test-Alive -ProcId $procId) {
            try { Stop-Process -Id $procId -Force -ErrorAction Stop } catch { }
            Write-Ok "stopped $name (pid $procId)"
            $stopped = $true
        }
    }
    # Orphans from a previous run, matched by process identity.
    foreach ($pair in @(@($EndpointPort, 'TCP'), @($DashboardPort, 'TCP'),
                        @($ProxyPort, 'TCP'), @($DnsPort, 'UDP'))) {
        $owner = Get-OurPortOwner -Port $pair[0] -Protocol $pair[1]
        if ($owner -gt 0) {
            try { Stop-Process -Id $owner -Force -ErrorAction Stop } catch { }
            Write-Ok "freed $($pair[1])/$($pair[0]) (pid $owner)"
            $stopped = $true
        }
    }
    if (Test-Path $PidFile) { Remove-Item $PidFile -Force -ErrorAction SilentlyContinue }
    if (-not $stopped) { Write-Host '  nothing was running' }
    Write-Host ''
}

# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #
function Invoke-Status {
    Write-Step 'WARDEN status'
    Write-Host "  binary    : $Bin"
    Write-Host "  config    : $ConfigPath"
    Write-Host "  data      : $DataDir"
    Write-Host "  logs      : $LogDir"
    Write-Host ''
    $any = $false
    foreach ($svc in @(@('endpoint', $EndpointPort, 'TCP'), @('dashboard', $DashboardPort, 'TCP'),
                        @('proxy', $ProxyPort, 'TCP'), @('dns', $DnsPort, 'UDP'))) {
        $name = $svc[0]; $port = $svc[1]; $proto = $svc[2]
        $ours = Get-OurPortOwner -Port $port -Protocol $proto
        if ($ours -gt 0) {
            Write-Ok ("{0,-10} {1}/{2,-6} pid {3}" -f $name, $proto.ToLower(), $port, $ours)
            $any = $true
        } else {
            $foreign = Get-PortOwner -Port $port -Protocol $proto
            if ($foreign -gt 0) {
                Write-Host ("  [--] {0,-10} {1}/{2,-6} taken by pid {3}" -f `
                    $name, $proto.ToLower(), $port, $foreign) -ForegroundColor Yellow
            } else {
                Write-Host ("  [--] {0,-10} {1}/{2,-6} down" -f $name, $proto.ToLower(), $port) `
                    -ForegroundColor DarkGray
            }
        }
    }
    Write-Host ''
    if ($any) {
        Write-Host "  dashboard : http://127.0.0.1:$DashboardPort"
        Write-Host "  settings  : http://127.0.0.1:$DashboardPort/settings"
    } else {
        Write-Host '  not running - start it with .\start.ps1'
    }
    Write-Host ''
}

# --------------------------------------------------------------------------- #
# start
# --------------------------------------------------------------------------- #
function Invoke-Start {
    Write-Step 'WARDEN - starting the entire app'

    if (-not (Test-Path $Bin)) {
        Write-Bad "warden.exe not found at $Bin"
        Write-Info 'Build it on Windows with:  cd rust; cargo build --release'
        Write-Info 'Or keep the cross-compiled path: rust\target\x86_64-pc-windows-gnu\release\warden.exe'
        exit 1
    }
    Write-Ok "binary    : $Bin"

    $pids = Read-Pids
    if ($pids) {
        foreach ($n in @('agent_pid', 'endpoint_pid')) {
            $v = 0
            if ($pids.PSObject.Properties.Name -contains $n) { $v = [int]$pids.$n }
            if (Test-Alive -ProcId $v) {
                Write-Bad "already running ($n = $v)"
                Write-Info 'stop it first:  .\start.ps1 stop'
                exit 1
            }
        }
    }
    foreach ($pair in @(@($EndpointPort, 'TCP'), @($DashboardPort, 'TCP'), @($ProxyPort, 'TCP'))) {
        $owner = Get-PortOwner -Port $pair[0] -Protocol $pair[1]
        if ($owner -gt 0) {
            if (Test-Ours -ProcId $owner) {
                Write-Bad "$($pair[1])/$($pair[0]) is already served by warden (pid $owner) - run .\start.ps1 stop"
            } else {
                Write-Bad "$($pair[1])/$($pair[0]) is held by another program (pid $owner)"
                Write-Info 'choose another port with -EndpointPort / -DashboardPort / -ProxyPort'
            }
            exit 1
        }
    }
    $udpOwner = Get-PortOwner -Port $DnsPort -Protocol 'UDP'
    if ($udpOwner -gt 0 -and -not (Test-Ours -ProcId $udpOwner)) {
        Write-Bad "UDP/$DnsPort is held by another program (pid $udpOwner) - choose another with -DnsPort"
        exit 1
    }

    New-Item -ItemType Directory -Force -Path $RunDir, $LogDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ConfigPath) | Out-Null

    if (-not (Test-Path $ConfigPath)) {
        if ([string]::IsNullOrWhiteSpace($Secret)) {
            $bytes = New-Object byte[] 32
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            $Secret = ($bytes | ForEach-Object { $_.ToString('x2') }) -join ''
        }
        $cfg = @"
# Generated by start.ps1 - safe to edit. Only these sections are written;
# everything else uses the agent's built-in defaults.

[endpoint]
base_url = "http://127.0.0.1:$EndpointPort/v1"
signing_secret = "$Secret"

[enforcement]
enabled = true
sink_doh_providers = true

[proxy]
enabled = true
port = $ProxyPort

[dns]
enabled = true
port = $DnsPort
wildcard_subdomains = true
log_queries = true
"@
        Set-Content -Path $ConfigPath -Value $cfg -Encoding UTF8
        Write-Ok "config    : $ConfigPath (new, secret generated)"
    } else {
        Write-Ok "config    : $ConfigPath (existing)"
    }

    # Re-read the secret so both sides agree.
    try {
        $m = Select-String -Path $ConfigPath -Pattern '^\s*signing_secret\s*=\s*"([^"]*)"' |
             Select-Object -First 1
        if ($m) { $Secret = $m.Matches[0].Groups[1].Value }
    } catch { }
    if ([string]::IsNullOrWhiteSpace($Secret)) { $Secret = 'devsecret' }

    $python = Get-Command python -ErrorAction SilentlyContinue
    if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
    if (-not $python) {
        Write-Warn 'Python not found: the analysis endpoint will be skipped.'
        Write-Info 'Blocking (hosts, DNS, proxy, extension) still works without it.'
    }

    $epProc = $null
    if ($python) {
        Write-Step '1/2  endpoint (analysis service)'
        $epArgs = @('-u', '-m', 'endpoint.server', '--port', "$EndpointPort", '--secret', $Secret)
        # -WindowStyle is Windows-only; gate it so the script is portable and can
        # be smoke-tested off Windows.
        $epParams = @{
            FilePath = $python.Source; ArgumentList = $epArgs
            WorkingDirectory = $Root; PassThru = $true
            RedirectStandardOutput = (Join-Path $LogDir 'endpoint.out.log')
            RedirectStandardError  = (Join-Path $LogDir 'endpoint.err.log')
        }
        if ($IsWindows) { $epParams['WindowStyle'] = 'Hidden' }
        $epProc = Start-Process @epParams
        if (Wait-Http -Url "http://127.0.0.1:$EndpointPort/v1/health" -Seconds 15) {
            Write-Ok "listening on http://127.0.0.1:$EndpointPort  (pid $($epProc.Id))"
        } else {
            Write-Bad 'endpoint did not become healthy in 15s'
            Write-Info "see $(Join-Path $LogDir 'endpoint.err.log')"
            try { Stop-Process -Id $epProc.Id -Force } catch { }
            exit 1
        }
    }

    Write-Step '2/2  agent (capture, enforcement, dashboard, proxy, dns)'
    $agArgs = @('--config', $ConfigPath, 'run', '--dashboard', '--dashboard-port', "$DashboardPort")
    $agParams = @{
        FilePath = $Bin; ArgumentList = $agArgs
        WorkingDirectory = $Root; PassThru = $true
        RedirectStandardOutput = (Join-Path $LogDir 'agent.out.log')
        RedirectStandardError  = (Join-Path $LogDir 'agent.err.log')
    }
    if ($IsWindows) { $agParams['WindowStyle'] = 'Hidden' }
    try {
        $agProc = Start-Process @agParams
    } catch {
        # The agent failed to launch AFTER the endpoint was already up. Without
        # this the endpoint is orphaned: a stray Python process still holding port
        # 8787, which then blocks the next start. Observed for real when the
        # launch failed, so the cleanup is not hypothetical.
        Write-Bad "could not start the agent: $($_.Exception.Message)"
        if ($epProc -and (Test-Alive -ProcId $epProc.Id)) {
            try { Stop-Process -Id $epProc.Id -Force -ErrorAction Stop } catch { }
            Write-Info "stopped the endpoint (pid $($epProc.Id)) so nothing is left behind"
        }
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        exit 1
    }

    $pidObj = [ordered]@{ agent_pid = $agProc.Id; endpoint_pid = 0 }
    if ($epProc) { $pidObj.endpoint_pid = $epProc.Id }
    $pidObj | ConvertTo-Json | Set-Content -Path $PidFile -Encoding UTF8

    Start-Sleep -Seconds 3
    if (-not (Test-Alive -ProcId $agProc.Id)) {
        Write-Bad 'the agent exited immediately'
        Get-Content (Join-Path $LogDir 'agent.err.log') -Tail 15 -ErrorAction SilentlyContinue |
            ForEach-Object { Write-Info $_ }
        if ($epProc) { try { Stop-Process -Id $epProc.Id -Force } catch { } }
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        exit 1
    }

    Write-Step 'Running'
    Write-Ok ("{0,-10} {1}" -f 'agent', "pid $($agProc.Id)")
    if ($epProc) { Write-Ok ("{0,-10} {1}" -f 'endpoint', "pid $($epProc.Id)") }
    Write-Host ''
    Write-Host "  dashboard  http://127.0.0.1:$DashboardPort"
    Write-Host "  settings   http://127.0.0.1:$DashboardPort/settings"
    Write-Host "  logs       $LogDir"
    Write-Host ''

    # Report each listener by checking it, not by assuming the config took effect.
    if ((Get-OurPortOwner -Port $ProxyPort -Protocol 'TCP') -gt 0) {
        Write-Ok ("{0,-10} {1}" -f 'proxy', "127.0.0.1:$ProxyPort")
    } else {
        Write-Warn "proxy is NOT listening on $ProxyPort - see the agent log"
    }
    if ((Get-OurPortOwner -Port $DnsPort -Protocol 'UDP') -gt 0) {
        Write-Ok ("{0,-10} {1}" -f 'dns', "127.0.0.1:$DnsPort")
    } else {
        Write-Warn "dns is NOT listening on $DnsPort - see the agent log"
    }

    if (-not $IsAdmin -and $DnsPort -ne 53) {
        Write-Host ''
        Write-Warn "the resolver is on :$DnsPort, so it is NOT system-wide yet."
        Write-Info 'To cover every app on this machine, open an ADMIN PowerShell and run:'
        Write-Info '  .\start.ps1 -DnsPort 53'
        Write-Info "  & '$Bin' hosts --install-service"
        Write-Info 'then point the adapter at 127.0.0.1, or use:'
        Write-Info '  warden.exe hosts --sync'
    }

    if (Select-String -Path $ConfigPath -Pattern '^\s*sink_doh_providers\s*=\s*true' -Quiet) {
        Write-Host ''
        Write-Warn 'DNS-over-HTTPS is being sunk (sink_doh_providers = true).'
        Write-Info 'That deliberately trades DNS privacy for local filtering: your DNS'
        Write-Info 'becomes visible to this machine instead of being hidden by DoH.'
        Write-Info 'Turn it off with:  warden.exe doh --unsink  (and set the flag false)'
    }

    # Register the native-messaging host. Unprivileged on Windows (HKCU registry
    # + a JSON file), so the extension works without a separate manual step.
    $nmh = Join-Path (Split-Path -Parent $Bin) 'warden-nmh.exe'
    if (Test-Path $nmh) {
        try {
            $out = & $nmh --install 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Ok 'extension host registered (Chrome, Edge, Brave, Chromium)'
            } else {
                Write-Warn "could not register the extension host: $out"
            }
        } catch {
            Write-Warn "could not register the extension host: $($_.Exception.Message)"
        }
    } else {
        Write-Info "warden-nmh.exe not found beside the agent - the browser extension will not work"
    }

    $ext = Join-Path $Root 'browser-extension'
    if (Test-Path $ext) {
        Write-Host ''
        Write-Info 'browser extension: load browser-extension\ unpacked at chrome://extensions,'
        Write-Info 'then reload it once so the new permissions apply.'
    }

    Write-Host ''
    Write-Host '  Ctrl-C to stop.' -ForegroundColor DarkGray
    Write-Host ''

    try {
        Wait-Process -Id $agProc.Id
    } finally {
        Write-Step 'Shutting down'
        foreach ($p in @($agProc, $epProc)) {
            if ($p -and (Test-Alive -ProcId $p.Id)) {
                try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch { }
            }
        }
        Remove-Item $PidFile -Force -ErrorAction SilentlyContinue
        Write-Ok "stopped - logs kept in $LogDir"
        Write-Host ''
    }
}

switch ($Command.ToLower()) {
    'start'   { Invoke-Start }
    'stop'    { Invoke-Stop }
    'status'  { Invoke-Status }
    'restart' { Invoke-Stop; Invoke-Start }
    default   { Write-Bad "unknown command '$Command' - try: start | stop | status | restart"; exit 1 }
}
