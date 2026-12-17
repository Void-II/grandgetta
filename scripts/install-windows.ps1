<#
.SYNOPSIS
  Install Grandgetta on Windows Server (2016+) / Windows 10-11 x64.

.DESCRIPTION
  Copies grandgetta.exe + ui\ + assets\ to C:\ProgramData\Grandgetta,
  registers a real Windows Service named "Grandgetta" (auto-start,
  restart on failure), opens the Windows Firewall for the panel port
  and the inbound ports you list, starts the service and checks
  /api/health.

  The panel refuses a non-loopback bind without a login token, so
  when -Bind is not loopback and no -PanelToken is given, a random
  token is generated, stored in the service's registry Environment
  value (GAK_PANEL_TOKEN) and printed once at the end. Save it.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
  powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Port 8787 -InboundPorts 443,8443
  powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Bind 127.0.0.1 -NoFirewall
  powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Uninstall          # keeps data
  powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -Uninstall -Purge   # deletes data too
#>
[CmdletBinding()]
param(
    [int]$Port = 8787,
    [string]$Bind = "0.0.0.0",
    [string]$InstallDir = "$env:ProgramData\Grandgetta",
    [string]$PanelToken = "",
    [int[]]$InboundPorts = @(443),
    [switch]$NoFirewall,
    [switch]$NoService,
    [switch]$Uninstall,
    [switch]$Purge
)
$ErrorActionPreference = "Stop"
$ServiceName = "Grandgetta"

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
if (-not (Test-Admin)) { throw "Run PowerShell as Administrator." }

if ($Uninstall) {
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
        sc.exe delete $ServiceName | Out-Null
        Write-Host "Service '$ServiceName' removed."
    }
    Get-NetFirewallRule -DisplayName "Grandgetta*" -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
    Write-Host "Firewall rules removed."
    if ($Purge -and (Test-Path $InstallDir)) {
        Remove-Item $InstallDir -Recurse -Force
        Write-Host "Deleted $InstallDir"
    } else {
        Write-Host "Data kept in $InstallDir (use -Purge to delete)."
    }
    return
}

# --- locate payload (zip layout: exe beside this script, or repo layout) ---
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$exeSrc = @("$here\grandgetta.exe", "$here\..\grandgetta.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $exeSrc) { throw "grandgetta.exe not found next to this script." }
$uiSrc = @("$here\ui", "$here\..\ui") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
$assetsSrc = @("$here\assets", "$here\..\assets") |
    Where-Object { Test-Path $_ } | Select-Object -First 1

# --- stop an existing service so the exe can be replaced ---
if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service $ServiceName -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item $exeSrc "$InstallDir\grandgetta.exe" -Force
if ($uiSrc) {
    New-Item -ItemType Directory -Force -Path "$InstallDir\ui" | Out-Null
    Copy-Item "$uiSrc\*" "$InstallDir\ui\" -Recurse -Force
}
if ($assetsSrc) {
    New-Item -ItemType Directory -Force -Path "$InstallDir\assets" | Out-Null
    Copy-Item "$assetsSrc\*" "$InstallDir\assets\" -Recurse -Force
}
Write-Host "Installed files to $InstallDir"
& "$InstallDir\grandgetta.exe" version

# --- panel token: required for any non-loopback bind (fail-closed) ---
$isLoopback = $Bind -in @("127.0.0.1", "::1", "localhost")
$generated = $false
if (-not $isLoopback -and -not $PanelToken) {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $PanelToken = [Convert]::ToBase64String($bytes).TrimEnd("=").Replace("+","-").Replace("/","_")
    $generated = $true
}

if (-not $NoService) {
    $binPath = "`"$InstallDir\grandgetta.exe`" service --bind $Bind --port $Port --root `"$InstallDir\ui`""
    if (Get-Service $ServiceName -ErrorAction SilentlyContinue) {
        sc.exe config $ServiceName binPath= $binPath start= auto | Out-Null
    } else {
        sc.exe create $ServiceName binPath= $binPath start= auto `
            DisplayName= "Grandgetta Panel" | Out-Null
    }
    sc.exe description $ServiceName "Grandgetta — fully free, smart, multilayer VPN panel (Rust core)" | Out-Null
    # Restart on failure: 5s, 5s, then 30s; failure count resets daily.
    sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
    if ($PanelToken) {
        # Per-service environment (read by SCM at start); the token is
        # never put on the command line, where the process list shows it.
        $reg = "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
        New-ItemProperty -Path $reg -Name Environment -PropertyType MultiString `
            -Value @("GAK_PANEL_TOKEN=$PanelToken") -Force | Out-Null
    }
    Start-Service $ServiceName
    Write-Host "Service '$ServiceName' started (auto-start, restart on failure)."
}

if (-not $NoFirewall) {
    Get-NetFirewallRule -DisplayName "Grandgetta*" -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName "Grandgetta Panel" -Direction Inbound `
        -Protocol TCP -LocalPort $Port -Action Allow | Out-Null
    foreach ($p in $InboundPorts) {
        New-NetFirewallRule -DisplayName "Grandgetta Inbound $p TCP" -Direction Inbound `
            -Protocol TCP -LocalPort $p -Action Allow | Out-Null
        # UDP too: Hysteria2 / TUIC / WireGuard inbounds are UDP.
        New-NetFirewallRule -DisplayName "Grandgetta Inbound $p UDP" -Direction Inbound `
            -Protocol UDP -LocalPort $p -Action Allow | Out-Null
    }
    Write-Host "Firewall: panel TCP $Port + inbounds $($InboundPorts -join ',') TCP/UDP allowed."
}

# --- health check (loopback probe, token not needed for /api/health) ---
$ok = $false
foreach ($i in 1..15) {
    try {
        $h = Invoke-RestMethod "http://127.0.0.1:$Port/api/health" -TimeoutSec 2
        # Panel liveness, not VPN health (detail ok is honest:
        # false until an engine+config actually pass).
        if ($h.ok -or $h.panel -eq "running") { $ok = $true; break }
    } catch { Start-Sleep -Milliseconds 700 }
}
if ($ok) { Write-Host "Health check OK: http://127.0.0.1:$Port/api/health" }
else { Write-Warning "Panel did not answer yet — check: Get-Service $ServiceName; Event Viewer." }

Write-Host ""
Write-Host "Grandgetta panel: http://<server-ip>:$Port/"
if ($PanelToken) {
    Write-Host "Panel token (send as 'Authorization: Bearer <token>'):"
    Write-Host "  $PanelToken"
    if ($generated) { Write-Host "  ^ generated now — save it; it is not shown again." }
}
Write-Host "Manage: Start-Service/Stop-Service/Restart-Service $ServiceName"
Write-Host "Uninstall: .\install-windows.ps1 -Uninstall [-Purge]"
