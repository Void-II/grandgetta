# Grandgetta on Windows Server

Grandgetta's Rust core builds and runs on Windows (x86_64) as a single
`grandgetta.exe` — same panel, same 41 toggles, same configs as Linux.
No runtime to install: the exe only uses Windows system DLLs.

## Install (Windows Server 2016+ / Windows 10-11 x64)

1. NOTE: no Windows zip is published in Releases yet (checked v1.0.7 assets: Linux binaries, MANIFEST.json, SHA256SUMS.txt only). Build `grandgetta.exe` from source, or wait for a published Windows asset — do not download one from elsewhere.
2. Open PowerShell **as Administrator** in that folder.
3. Run:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
```

That installs to `C:\ProgramData\Grandgetta`, registers a real Windows
Service named **Grandgetta** (auto-start, restart on failure), opens the
Windows Firewall for the panel port (8787) and inbound port 443 TCP/UDP,
starts the service and verifies `http://127.0.0.1:8787/api/health`.

Options:

```powershell
.\install-windows.ps1 -Port 8787 -InboundPorts 443,8443   # extra inbound ports
.\install-windows.ps1 -Bind 127.0.0.1 -NoFirewall          # loopback only (reverse proxy)
.\install-windows.ps1 -PanelToken "your-long-token"        # set your own token
.\install-windows.ps1 -Uninstall                           # remove service+firewall, keep data
.\install-windows.ps1 -Uninstall -Purge                    # remove everything
```

## Panel login token

The panel refuses a non-loopback bind without a login (fail-closed, same
as Linux). If you don't pass `-PanelToken`, the installer generates one,
stores it in the service's registry `Environment` value as
`GAK_PANEL_TOKEN` (never on the command line) and prints it once — save it.
Send it as `Authorization: Bearer <token>`.

## Manual / portable run (no service)

```powershell
.\grandgetta.exe version
.\grandgetta.exe toggles
.\grandgetta.exe serve --bind 127.0.0.1 --port 8787 --root ui
.\grandgetta.exe service --bind 127.0.0.1 --port 8787 --root ui   # foreground if not started by SCM
```

## What differs from Linux — honestly

- **Service**: Windows Service via SCM instead of systemd. The exe speaks
  the SCM protocol itself (`grandgetta service`); stop/restart with
  `Stop-Service Grandgetta` / `Restart-Service Grandgetta`.
- **Paths**: `C:\ProgramData\Grandgetta` instead of `/etc` + `/opt`.
- **Firewall**: Windows Firewall rules (installer) instead of iptables/nft.
  The Linux kill-switch (iptables) has no direct equivalent here — it stays
  off on Windows rather than pretending; use Windows Firewall outbound rules
  if you need fail-closed egress.
- **Proxy cores**: Xray and sing-box both ship official Windows builds;
  put `xray.exe` / `sing-box.exe` next to `grandgetta.exe` and point them at
  the generated configs. The protocols themselves (Reality, XHTTP,
  Hysteria2, TUIC, WireGuard, …) work the same on Windows.
- **Tor ultra layer**: Tor also runs on Windows; the Linux torrc examples in
  `config/` apply, with Windows paths.
- **Auto-update timer**: Linux-only for now (systemd timer / cron). On
  Windows, re-run the installer with a newer zip; it replaces the exe and
  restarts the service, keeping your data and token settings you pass again.
- **Stats**: `/api/system` RSS/load fields read `/proc` on Linux and report
  0 on Windows; health, toggles, configs and settings APIs are identical.

## Build from source

```powershell
# On Windows, or cross-compile from Linux with mingw-w64:
cargo build --release --target x86_64-pc-windows-gnu
# -> target\x86_64-pc-windows-gnu\release\grandgetta.exe
```
