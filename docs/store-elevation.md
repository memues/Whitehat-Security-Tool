# Whitehat Security Tool 7.6.2 — Microsoft Store review

This guide covers the x64 MSIX for **Whitehat Security Tool**, published by
**omni.apps** under Store ID `9MTVDV7FSJDS`. The dashboard and tray monitor
use `runFullTrust` for the WinForms desktop process and its Windows APIs.
They start at medium integrity with `asInvoker`. The package requests
`allowElevation` for the following optional actions selected by the user.

| Action | Why Windows administrator approval is needed |
| --- | --- |
| **Connections → Disconnect** | Windows requires administrator rights to close a single established IPv4 TCP connection through the IP Helper API. |
| **Connections → Disconnect & block / Blocked connections** | Only Windows administrators can create or remove the optional application-specific outbound firewall rule. |
| **Settings → Security log review → Review activity** | Windows may deny the current account read access to the local Security log. The app tries that account's existing permissions first. |

Each elevation request uses a separate instance of the packaged executable for one
operation. Neither helper starts monitoring or grants new rights to the
dashboard. The Store build excludes the standalone edition's administrator
actions for broad firewall settings, hosts, DNS and service changes.

## Check the TPM indicator without elevation

Open **Overview** as a standard user. On a TPM 2.0 device with the storage
and endorsement hierarchies enabled, the indicator can show **On** even
if Windows restricts WMI access. The [read-only TPM query](../src/Core/Tpm2Status.cs)
uses Windows TPM Base Services to read one public capability. It requests
no keys, changes no TPM settings and requires no approval prompt. The
[dashboard probe](../src/Core/SecurityPosture.cs) retains the WMI path for
older TPMs, elevated processes and inconclusive responses.

## Disconnect one TCP connection

The **Connections** card lists local TCP connections without elevation.
Disconnect lets a user interrupt a suspicious transfer without asking
Windows to end the application or block its other connections. Microsoft documents the
administrator requirement for [SetTcpEntry](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-settcpentry).
Whitehat requests only `MIB_TCP_STATE_DELETE_TCB` for one established IPv4
connection. IPv6 and other TCP states are view-only. Listeners are excluded.

The user reviews the app, PID and both endpoints before requesting UAC.
The app invokes `runas` with `--disconnect-tcp`, the PID, process creation
time and both IPv4 address and port pairs. The helper verifies elevation,
looks up the live owner and connection, then asks for a final confirmation
with **No** selected by default. Only a non-elevated interactive application
in the same Windows account and session is eligible. Entering another
administrator's credentials cannot authorize a disconnect for the original
user's process.

Immediately before the call, the helper checks the process identity again
and requires one established row with the same PID and endpoints. Missing,
ambiguous or changed selections fail. Windows identifies the connection by
endpoints alone, so the check and the call cannot be atomic. The helper makes
one attempt and exits. An active transfer may fail and the app can reconnect.
No firewall rule, persistent block or network configuration change is made.

### Check consent without disconnecting anything

Launch normally with UAC enabled on an administrator account. Use an
existing eligible row under **Connections**. If none is available, check
that **Disconnect** stays disabled and skip the following steps.

1. Choose **Disconnect**, then **No**. No UAC prompt should appear.
2. Repeat, choose **Yes** in the app and cancel the Windows UAC prompt.
   The dashboard should remain usable.
3. Repeat and approve UAC with the same account. Check the process name,
   path, PID and both endpoints, then choose **No** in the final dialog.
   The helper should exit without calling `SetTcpEntry`. If the connection
   has already closed, expect a warning instead.

## Prevent the same application from reconnecting

**Disconnect & block** is a separate choice. An unwanted transfer may resume
immediately if the application retries after a disconnect. The user can
authorize Windows Firewall to block outbound TCP from the verified executable
path to that single remote IPv4 address on all ports and profiles. This
applies to all users running that path. It does not cover other addresses,
protocols, other executables or an app moved to a new path. A shared IP may
host several services. Effective enforcement depends on firewall settings
and local or organizational policy.

The helper derives the executable from the verified live connection. It
accepts no executable path or general firewall command. The app requests
one block rule, then attempts to disconnect the selected session. If the
rule is saved but a disconnect cannot be confirmed, the dialog reports the
partial result. No firewall profile is disabled or enabled.

Choose **Connections → Blocked connections** to inspect and remove one
matching rule, even after restarting Whitehat or closing the target app.
Removal uses an opaque ID and validates the rule again. Windows requires
administrator permission to change its firewall policy. The second dialog
shows the target before making the change. Cancel either prompt to test
without changing the system. The rule persists after uninstall. It can also
be removed from Windows Defender Firewall with Advanced Security under
Outbound Rules. Look for the group **Whitehat Security Tool** and names
starting with **Whitehat Security Tool - TCP block -**. Verify the app and
address before removal.

## Process management

**Processes → End process** uses the dashboard's existing permissions
and never requests elevation or retries with administrator rights. It
requires confirmation and checks the selected process again on the same
handle used to end it. The app excludes system services, protected,
critical or elevated processes, processes owned by another account and
processes whose identity it cannot verify. To test safely,
select an eligible process, choose **End process**, then **No**. No UAC
prompt should appear and Whitehat should leave the process running.

## Read-only Security log review

Windows can deny the dashboard access to the Security log.
An unreadable log must be distinguished from a successful query with zero
matching records.

The review first tries the signed-in user's existing permissions. If that
works, the app displays the counts directly. Only an access denial offers
the user a choice to request administrator approval. For a single review,
this avoids granting ongoing log access through a group membership change
or running the entire monitor as administrator.

If the user agrees, the app requests Windows elevation through `runas`.
It starts the same executable with the sole argument `--review-security-log`.
That entry point checks for an elevated token and asks for confirmation
before reading. It accepts no custom query, file path, script or output
destination. The helper displays the result in its own local dialog and
exits when dismissed. The dashboard keeps its original permissions.

### What the review reads

The query covers the preceding 24 hours and counts up to the **500 newest
matching records** across these categories.

| Windows event ID | Count shown |
| --- | --- |
| 4624 with LogonType 10 | Successful remote interactive logons |
| 4625 | Failed logons |
| 4720 | User accounts created |

Windows filters the records before the app counts them by event ID. The app
does not read event messages or extract names or addresses. At 500 matches,
the summary warns that older events may be omitted. Counts depend on local
auditing and log retention. A zero count applies only to the reviewed data.

The review does not store, log, export or transmit its results. The elevated
helper does not send records or counts back to the dashboard. It does not
change audit policy, group membership, log contents or system settings.
Ordinary monitoring and its local alert history are separate from this
one-time review. See the [privacy policy](../PRIVACY.md).

### Reproduce the permission flow

Use Windows test accounts with UAC enabled. No Whitehat account or remote
service is required. On first launch, choose a local data folder if prompted.
Open **Settings → Security log review → Review activity** for each test.

| Test | Expected result |
| --- | --- |
| Use an account that can read the Security log. | The summary appears without an elevation request. |
| Use an account denied access and decline the initial in-app offer. | No helper starts. The dashboard remains usable. |
| Accept the offer and cancel the Windows UAC prompt. | No elevated review runs. The dashboard remains usable. |
| Approve UAC and decline the helper's confirmation. | The helper exits before reading the log. |
| Approve both prompts and confirm the read in the helper. | If Windows allows the read, the helper shows the three counts. Dismiss the dialog and verify that the helper exits. The original monitor remains at its previous privilege level. |
| Windows still denies access after approval. | The helper displays a warning and exits without reporting misleading zero counts or asking again. |

No test requires generating a failed sign-in or creating a Windows account.

## Preventing a file from launching again

For a user-owned, unpackaged EXE in the user's local Windows profile,
**Processes → End & quarantine**
displays the path and SHA-256 before confirmation. It ends only the selected
process and moves the verified file to recoverable local quarantine. If a
move fails after termination, the result explains that the file may still
run. Copies, reinstalls and other running instances are outside its scope.
The app rejects linked, system, shared-writable and protected targets.
It needs private recovery storage on the same local Windows drive.
This is a user-initiated file operation using existing rights. There is no
automatic process-killing service or machine-wide execution policy.

For a non-destructive check, review the prompt on a disposable user-owned
program and decline. Use **Processes → Quarantine** to restore a file after
checking its identity. The app checks the hash, refuses an occupied path
and never launches a restored file. Before removal, undo any rules or
quarantines you no longer need. Retain the data folder for recovery.

## Inspect the source and verify the files

- [MSIX capabilities and startup declaration](../packaging/msix/AppxManifest.xml.template) and [process execution level](../app.manifest)
- [Command dispatch](../Program.cs), [selection and action controls](../src/Ui/ActivityForm.cs) and [confirmation and UAC handling](../src/Ui/ActivityActions.cs)
- [TCP table](../src/Native/TcpTable.cs), [connection checks and SetTcpEntry](../src/Core/ConnectionReview.cs) and [process eligibility](../src/Core/DesktopProcess.cs)
- [Application-specific firewall rules](../src/Core/ConnectionBlocks.cs), [process quarantine](../src/Core/ProcessQuarantine.cs) and [undo controls](../src/Ui/ActivityRecoveryForm.cs)
- [Security log prompts and helper](../src/Ui/SecurityLogReview.cs) and [fixed event query](../src/Core/SecurityLogSummary.cs)
- [Settings entry point](../src/Ui/DashboardForm.Settings.cs) and [Store restrictions](../src/Core/PackageRuntime.cs)
- [Package build script](../scripts/Build-MsixPackage.ps1) and [regression tests](../tests/WhitehatSecurity.SmokeTests)

Use the [7.6.2 source tree](https://github.com/memues/Whitehat-Security-Tool/tree/v7.6.2)
and [SHA256SUMS.txt](https://github.com/memues/Whitehat-Security-Tool/releases/download/v7.6.2/SHA256SUMS.txt)
for this release. Compare each digest with the exact file named in the list.
The uploaded MSIX is hashed before Microsoft signing. A Store-signed package
can have a different digest. The standalone GitHub executable is a separate
build with a different permission model.

The release workflow requests a GitHub build provenance attestation over
the original MSIX and standalone EXE. For either file, run
`gh attestation verify FILE --repo memues/Whitehat-Security-Tool` with
the actual file path. This checks which workflow built those bytes.
Malware scanning and Microsoft Store certification are separate checks.
