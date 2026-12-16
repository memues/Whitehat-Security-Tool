# Whitehat Security Tool 7.5.1 — Microsoft Store review

This guide covers the x64 MSIX for **Whitehat Security Tool**, published by
**omni.apps** under Store ID `9MTVDV7FSJDS`. The package requests
`allowElevation` for one optional action in **Settings → Security log review
→ Review activity**. It shows three counts from the local Windows Security log.

## Why this action needs permission

The dashboard and tray monitor use `runFullTrust` for the WinForms desktop
process and its Windows APIs. They start at medium integrity with
`asInvoker`. Windows can still deny that process access to the Security log.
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

## What the review reads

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

## Reproduce the permission flow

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
The Store build keeps the standalone edition's other administrator actions
unavailable, including firewall, hosts, DNS and service changes.

## Inspect the source and verify the files

- [MSIX capabilities and startup declaration](../packaging/msix/AppxManifest.xml.template) and [process execution level](../app.manifest)
- [Command dispatch](../Program.cs), [review prompts and helper](../src/Ui/SecurityLogReview.cs) and [fixed event query](../src/Core/SecurityLogSummary.cs)
- [Settings entry point](../src/Ui/DashboardForm.Settings.cs) and [Store restrictions](../src/Core/PackageRuntime.cs)
- [Package build script](../scripts/Build-MsixPackage.ps1) and [regression tests](../tests/WhitehatSecurity.SmokeTests)

Use the [7.5.1 source tree](https://github.com/memues/Whitehat-Security-Tool/tree/v7.5.1)
and [SHA256SUMS.txt](https://github.com/memues/Whitehat-Security-Tool/releases/download/v7.5.1/SHA256SUMS.txt)
for this release. Compare each digest with the exact file named in the list.
The uploaded MSIX is hashed before Microsoft signing. A Store-signed package
can have a different digest. The standalone GitHub executable is a separate
build with a different permission model.
