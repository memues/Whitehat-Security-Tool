# Whitehat Security Tool

Whitehat Security Tool is a real-time Windows monitor built with C#, .NET 8 and WinForms.

- [Microsoft Store](https://apps.microsoft.com/detail/9MTVDV7FSJDS) distributes the packaged edition. Windows manages installation, updates and optional startup. The dashboard and tray monitor run with the current user's permissions.
- [GitHub Releases](https://github.com/memues/Whitehat-Security-Tool/releases/latest) distributes the standalone x64 executable. Some optional actions in this edition request administrator approval.

Read the [privacy policy](PRIVACY.md), also available offline from the tray menu. See [Store packaging and validation](docs/store-submission.md) for the differences between editions.

## Dashboard in 7.6

The screenshots use sample data in the Store build. The interface is in English.

### Overview

In 7.6.2, the TPM indicator can show **On** for TPM 2.0 when Windows
restricts access to the WMI provider. Whitehat reads the storage and
endorsement hierarchy flags through Windows TPM Base Services with the
current account. If the check is inconclusive, Whitehat tries WMI.
**Unknown** means the app could not determine the state. This indicator
does not verify attestation or diagnose tampering.

Select any of the four counters with the mouse or keyboard. **Total alerts** opens the complete history. **App uptime** shows session details, opens the console or lets you exit Whitehat after confirmation. Double-click a recent alert or press Enter to open its details.

![Overview with live counters, security checks and recent alerts](docs/screenshots/status.png)

### Connections and processes

**Connections** shows TCP endpoints, states and the owning process. **Processes** shows application paths, process IDs and memory usage. Search either list with Ctrl+F and refresh with F5. Select one row to review available actions. Protected, elevated and unverifiable targets stay read-only.

- **Disconnect** closes one established IPv4 TCP session after Windows administrator approval from the same account and a final confirmation. A transfer can fail and the application can reconnect. IPv6 is view-only.
- **Disconnect & block** saves a Windows Firewall rule for this application path and remote IPv4 address, then attempts to close the session. It covers outbound TCP on all ports and network profiles for anyone using that path. Other addresses, applications and protocols remain available. The rule persists after uninstall. Use **Blocked connections** to remove it, or review the Whitehat Security Tool group in Windows Firewall.
- **End process** uses existing permissions and checks the selected application's identity again before ending it. Save your work first.
- **End & quarantine** stops an eligible process and moves its verified executable out of the way. Restore trusted files from **Processes → Quarantine**. This does not cover other copies, a reinstall or another instance that is already running.

See [permission details, limitations and cancellation steps](docs/store-elevation.md).

![Review one selected IPv4 connection](docs/screenshots/connections.png)

![Process list with a selected application and the End process action](docs/screenshots/processes.png)

### Alert history

Search the title, message or category, narrow the results by severity and category, and export matching alerts to CSV or JSON. Select a finding for its full message and available actions. History survives restarts.

![Alert filters and selected connection details](docs/screenshots/alerts.png)

### Settings

Search settings by name or description. Press Escape in the search field to bring back the full list. Filtering leaves the switches unchanged.

Version 7.5.1 adds **Security log review → Review activity**. See counts for remote desktop logons, failed logons and new accounts in the last 24 hours. If Windows denies access, you can approve a [one-time read](docs/store-elevation.md) without changing live monitoring or group membership. Store availability depends on Microsoft certification.

![Searchable settings with grouped notification switches](docs/screenshots/settings.png)

### Behavioural scan

Start or cancel a scan for hidden processes, executable private memory and drivers with known vulnerable names. Review each finding before acting.

![Behavioural scan ready to start](docs/screenshots/ai-threats.png)

This repository previously also contained a PowerShell implementation (`SecurityMonitor.ps1`) plus an experimental C kernel driver. Both have been removed — only the C# version remains. The C# version avoids PowerShell-specific AMSI heuristics that the script implementation triggered because of its plaintext attack-tool name lists, hidden-window plus execution-policy-bypass combination, and download-cradle install pattern.

A compiled `.exe` reduces those script-specific triggers; endpoint security products can and should still scan the resulting binary:

| Old PowerShell problem | How the compiled `.exe` solves it |
|------------------------|-----------------------------------|
| AMSI scans PowerShell source for malware substrings | No PowerShell monitor script; endpoint protection still scans the binary |
| Each pattern becomes part of the PowerShell token stream | Detection logic is compiled into the application assembly |
| Long-running `-ExecutionPolicy Bypass -WindowStyle Hidden` monitor flagged | Native monitoring engines; short elevated PowerShell helpers run only after an explicit admin setting change |
| Persistence + download + hidden window in one script = `Heur.Boxter` | Single binary, no install cradle |
| Script parsing on every run | Compiled application startup |
| End user has to allow PowerShell execution policy | End user just runs `WhitehatSecurity.exe` |

## Build

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0) version pinned in [global.json](global.json).

```pwsh
dotnet build -c Release
```

Single-file self-contained release (one `.exe`, no .NET runtime needed on the target machine):

```pwsh
dotnet publish -c Release -r win-x64 --self-contained
```

The published binary lives at `bin\Release\net8.0-windows\win-x64\publish\WhitehatSecurity.exe`.

Run the Windows smoke-test harness:

```pwsh
dotnet run --project tests\WhitehatSecurity.SmokeTests -c Release
```

## Standalone installation and removal

The `.exe` is its own installer. Just download `WhitehatSecurity.exe` from the latest release and double-click it:

- **First run from outside Program Files**: a small dialog asks whether you want to install system-wide. Yes → triggers UAC, then:
  - copies the `.exe` to `C:\Program Files\Whitehat Security\`
  - registers in Windows **Apps & Features**
  - creates a **Start Menu** shortcut
  - creates a shortcut on **the user's Desktop** (handles OneDrive Known Folder Move) and on the **Public Desktop**
  - optionally adds an **HKLM\…\Run** startup entry only after you agree in a separate prompt (default: No); upgrades preserve the existing preference
- **Updating**: run a newer `.exe` from outside the install directory. It compares its own version with the copy in `C:\Program Files\Whitehat Security\` and offers to update it; accepting stops the running installed instance, replaces the binary, and restarts it in tray mode. Answering *No* runs the new copy portably and leaves the installed one untouched.
- **Uninstall**: open *Settings → Apps → Apps & Features*, find **Whitehat Security Tool**, click *Uninstall*. Or run `WhitehatSecurity.exe --uninstall` from a terminal. UAC is requested when needed. The uninstaller removes application files, shortcuts, startup and uninstall registration, app-managed firewall/hosts rules, and restores saved IPv4/IPv6 DNS settings. Final file removal waits for the app to exit. Cleanup failures preserve registration for retry. User logs, quarantine, settings, and remediation recovery records are retained; review these before manually deleting the data folder.

CLI flags:

| Flag | Effect |
|------|--------|
| (none) | Tray icon + dashboard |
| `--silent` | Tray icon only, no dashboard auto-open, no install prompt |
| `--install` | Copy self to Program Files and register in Apps & Features; request UAC when needed |
| `--autostart` | With `--install`, explicitly enable startup at logon; omitted by silent Store installs |
| `--uninstall` | Remove the application with UAC when needed; retain user data |
| `--quiet` | Suppress installer dialogs, including errors; UAC may still appear; check the process exit code |
| `--tab <name>` | Open a dashboard tab (`Status`, `Alerts`, `AI`, `Settings`, `Logs`, or `Console`) |

## Layout

```
.
├── WhitehatSecurity.csproj
├── app.manifest                  # asInvoker / longPath manifest
├── Program.cs                    # entry point + single-instance mutex
└── src/
    ├── Core/
    │   ├── NotifyConfig.cs       # JSON config (notification_config.json)
    │   ├── Logger.cs             # daily rolling log files
    │   ├── Alert.cs              # alert record + AlertGate
    │   ├── CsvSafety.cs          # formula-safe CSV escaping
    │   ├── FileInvestigator.cs    # SHA-256 / signature / version inspection
    │   ├── QuarantineManager.cs   # recoverable file quarantine
    │   ├── RegistryRollbackService.cs # typed, conflict-safe registry rollback
    │   ├── ServiceRemediationService.cs # stop/disable + persistent restore state
    │   ├── DnsConfiguration.cs  # transactional DNS / DoH apply and rollback
    │   └── MonitorHost.cs        # background loop runner
    ├── Engines/
    │   ├── IMonitorEngine.cs     # engine contract
    │   ├── ConnectionEngine.cs   # outbound TCP / new remote IPs
    │   ├── ListenerEngine.cs     # new listening sockets
    │   ├── ProcessEngine.cs      # unsigned new processes
    │   ├── DriverEngine.cs       # new / removed kernel drivers
    │   ├── ServiceEngine.cs      # new Windows services
    │   ├── RegistryEngine.cs     # Run/RunOnce + tampering keys
    │   ├── HostsEngine.cs        # hosts-file hash watch
    │   ├── FirmwareEngine.cs     # .sys / .efi / .rom hashing
    │   ├── RdpEngine.cs          # Remote Desktop state changes
    │   └── SecurityEventEngine.cs# Windows Security log events
    ├── Native/
    │   ├── AuthenticodeVerifier.cs # embedded + catalog signatures
    │   ├── NativeMethods.cs      # P/Invoke (kernel32, ntdll, iphlpapi)
    │   ├── NativeStructs.cs      # MIB_TCPROW_OWNER_PID, etc.
    │   └── NotifyIconPromote.cs  # legacy helper, no longer called
    └── Ui/
        ├── TrayApplicationContext.cs
        ├── DashboardForm.cs
        ├── DashboardForm.Designer.cs
        ├── DashboardForm.Alerts.cs
        ├── DashboardForm.Settings.cs
        ├── DashboardForm.Tools.cs
        ├── DashboardList.cs
        ├── Theme.cs
        ├── WindowFit.cs
        └── ToastNotifier.cs
```

## Standalone features

| Feature                                              | Status |
|------------------------------------------------------|:------:|
| Six-page sidebar dashboard (Overview / Alerts / Behavioural scan / Settings / Log files / Console) | ✓ |
| Self-installing single .exe (Apps & Features integration) | ✓ |
| Optional auto-start at logon via HKLM Run key (`--silent`) | ✓ |
| Desktop + Start Menu shortcuts on install            | ✓ |
| System tray icon + context menu                      | ✓ |
| Tray visibility follows Windows user preferences | ✓ |
| Balloon / toast notifications                        | ✓ |
| Outbound TCP connection tracker                      | ✓ |
| New listening port detection                         | ✓ |
| Unsigned process detection                           | ✓ |
| Embedded and Windows catalog signature validation    | ✓ |
| Driver baseline + change detection                   | ✓ |
| Service baseline + change detection                  | ✓ |
| Run / RunOnce registry watch                         | ✓ |
| Tamper-key registry watch (32 + 64-bit views)        | ✓ |
| Hosts-file SHA-256 watch                             | ✓ |
| Firmware (`.sys` / `.efi` / `.rom`) hash watch       | ✓ |
| Hidden process detection via `NtQuerySystemInformation` | ✓ |
| RWX private memory scanner                           | ✓ |
| BYOVD vulnerable driver detection                    | ✓ |
| RDP enable/disable monitoring                        | ✓ |
| Security log monitoring (remote/failed logons, new accounts; permission-dependent) | ✓ |
| **`Connection` notification opt-in by default**      | ✓ |
| Per-day rolling log files                            | ✓ |
| Single-instance activation (shortcuts reopen the running dashboard) | ✓ |
| Overview **live** security checks (Defender / Firewall / UAC / RDP / SecureBoot / TPM / HVCI / BitLocker) | ✓ |
| Alerts page search + severity & category filters     | ✓ |
| Alert history persisted across restarts              | ✓ — replayed into the Alerts page at startup from `alert-history.jsonl`, remediation payloads included |
| 13 alert categories, each with its own settings toggle | ✓ |
| TCP monitoring across IPv4 **and** IPv6              | ✓ — a dual-stack socket bound to `::` appears only in the IPv6 table, so IPv4-only enumeration missed most listeners |
| Every alert action available as a button, not only on right-click | ✓ — the detail strip wraps, so the buttons stay inside the panel at any window size |
| Layout regression test across five window size cases      | ✓ — fails the build on any control that overflows its parent, overlaps a sibling, or clips its text |
| Alerts page export to CSV / JSON                     | ✓ |
| Alerts page sortable column headers                  | ✓ |
| Category-aware alert investigation and response      | ✓ |
| Recoverable file quarantine + restore/permanent delete | ✓ |
| Typed registry rollback with stale-change protection | ✓ |
| Service/driver stop-disable + persistent restore state | ✓ |
| Firewall IP block + unblock from alert details       | ✓ |
| Audible alert (`BeepOnAlert`)                        | ✓ |
| Full alert detail and response actions               | ✓ — unconditional since v7.4.12; the `ShowThreatDetails` toggle that hid them shipped switched off and is gone |
| 3 firewall profile toggles + 4 firewall block rules  | ✓ |
| Block-all-outbound rule                              | Removed in v7.4.5 — it cuts the machine off the network, including this program's own checks. Any rule left by an earlier version is deleted on upgrade |
| Hosts-based blocklists (Trackers / Malware / Telemetry) | ✓ |
| Routed-adapter DNS switching with verification, repair, and transactional rollback | ✓ — IPv4 and IPv6 resolvers together; IPv6 is applied only on interfaces holding an IPv6 default route, and the status line says when it was skipped |
| DNS-over-HTTPS for both provider resolvers (Windows 11) | ✓ — sets the per-interface `DohInterfaceSettings` keys Windows actually reads, so the adapter reports Encrypted in Settings; encrypted-preferred with fallback, so an unreachable DoH endpoint cannot take name resolution down |
| DNS-bypass lock                                      | Removed in v7.4.15 — a blanket port-53 block also blocks the Windows DNS client. Any rule left by an earlier version is deleted on upgrade |
| Security event monitoring                            | Needs elevation or membership of the local **Event Log Readers** group. The Settings page marks the category `[UNAVAILABLE]` and the log says why, instead of appearing to watch |
| ETW provider listener                                | TODO |
| WinRT toast (vs legacy balloons)                     | TODO |
| Sidebar collapse animation                           | TODO |
| Live charts on Overview                           | TODO |

The TODO items are documented in the source so adding them later does not require changes to the `IMonitorEngine` contract or the dispatcher.

## Run

```pwsh
.\WhitehatSecurity.exe            # tray + dashboard
.\WhitehatSecurity.exe --silent   # tray only, no dashboard auto-open
```

The first run writes `notification_config.json` next to the executable with the **same defaults** as the PowerShell version, including `Connection = false` (the noisiest category is opt-in).

## License

Whitehat Security Tool is licensed under the [MIT License](LICENSE),
copyright (c) 2026 memues. This documents the existing MIT declaration in the
original repository and C# source headers; see the [license provenance](docs/license-provenance.md).

Bundled dependencies retain their own copyright and license notices in
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt). The application includes both
documents offline in its **Licenses and Notices** tray menu.
