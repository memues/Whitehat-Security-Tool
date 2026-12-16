// SPDX-License-Identifier: MIT
using System.ComponentModel;
using System.Diagnostics;
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

internal static class ActivityActions
{
    private const string DisconnectTitle = "Disconnect TCP connection";
    private const string Stale = "This connection is no longer available to this account. Refresh the list and verify the application and both addresses.";

    internal static async Task<bool> EndAsync(Form owner, DesktopProcess process)
    {
        const string title = "End process";
        if (process.Restriction is { } reason)
        {
            Warn(owner, reason, title);
            return false;
        }
        if (!Confirm(owner, $"End {process.Name} (PID {process.Pid})?\n\n{process.Path}\n\n" +
            "Unsaved changes in this application may be lost. Only this process will be ended.", title))
            return false;
        try
        {
            // End uses a single, validated handle. Never escalate or retry by PID.
            await Task.Run(process.End);
            return true;
        }
        catch (Exception)
        {
            if (!owner.IsDisposed) Warn(owner, "Windows denied the request or the selected process changed. Check the refreshed process list.", title);
            return false;
        }
    }

    internal const string BlockCommand = "--block-selected-tcp";
    internal const string UnblockCommand = "--remove-selected-block";

    internal static bool HasNetworkCommand(string[] args) =>
        args.Any(a => a.StartsWith(ConnectionReview.Command, StringComparison.OrdinalIgnoreCase)
                   || a.StartsWith(BlockCommand, StringComparison.OrdinalIgnoreCase)
                   || a.StartsWith(UnblockCommand, StringComparison.OrdinalIgnoreCase));

    internal static bool ValidRequest(string[] args)
    {
        if (args is [UnblockCommand, var id]) return ConnectionBlock.IsId(id);
        if (args.Length != 5 || args[0] is not (ConnectionReview.Command or BlockCommand)) return false;
        return ConnectionReview.ParseArguments([ConnectionReview.Command, .. args[1..]]) is not null;
    }

    internal static Task DisconnectAsync(Form owner, ConnectionReview connection) =>
        NetworkActionAsync(owner, connection, block: false);

    internal static Task BlockAsync(Form owner, ConnectionReview connection) =>
        NetworkActionAsync(owner, connection, block: true);

    private static string BlockScope(ConnectionReview connection) =>
        $"Block outbound TCP from this executable to {connection.Remote.Address} on all ports and Windows network profiles, " +
        "then disconnect this session? This can interrupt other transfers from the same app to this IP. " +
        "The rule applies to this path for all users, including after a restart or uninstall. " +
        "Other addresses and protocols remain available.\n\nRemove the rule under Connections > Blocked connections or in Windows Firewall.";

    private static async Task NetworkActionAsync(Form owner, ConnectionReview connection, bool block)
    {
        var title = block ? "Disconnect and block" : DisconnectTitle;
        try
        {
            if ((block ? ConnectionBlock.Restriction(connection) : connection.Restriction) is { } reason)
            {
                Warn(owner, reason, title);
                return;
            }
            if (Installer.IsElevated())
            {
                ConfirmAndDisconnect(owner, connection, block);
                return;
            }
            var impact = block ? BlockScope(connection) : "Disconnect this one connection? The application can reconnect.";
            if (!Confirm(owner, Details(connection) + "\n\n" + impact +
                "\n\nWindows will request administrator approval. Use the same account and verify the target again.", title)) return;
            var args = connection.ToArguments();
            if (ConnectionReview.Resolve(args) is null)
            {
                Warn(owner, Stale, title);
                return;
            }
            if (block) args[0] = BlockCommand;
            await LaunchNetworkHelperAsync(args);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == InstallerExitCodes.Cancelled) { }
        catch (Exception)
        {
            if (!owner.IsDisposed) Warn(owner, "Windows could not complete this request. Refresh the list and check your permissions.", title);
        }
    }

    private static async Task LaunchNetworkHelperAsync(string[] args)
    {
        var self = Environment.ProcessPath;
        if (!ValidRequest(args) || self is null || !Path.IsPathFullyQualified(self) ||
            System.Reflection.Assembly.GetEntryAssembly() != typeof(ActivityActions).Assembly)
            throw new InvalidOperationException();
        var start = new ProcessStartInfo
        {
            FileName = self,
            WorkingDirectory = Path.GetDirectoryName(self)!,
            UseShellExecute = true,
            Verb = "runas",
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var child = Process.Start(start) ?? throw new InvalidOperationException();
        await child.WaitForExitAsync();
        if (child.ExitCode is not (0 or InstallerExitCodes.Cancelled or InstallerExitCodes.InstallFailure))
            throw new InvalidOperationException();
    }

    // Reconstruct all paths and rule details from Windows, not caller-provided text.
    internal static int RunDisconnectHelper(string[] args)
    {
        if (!ValidRequest(args)) return InstallerExitCodes.InvalidParameter;
        if (!Installer.IsElevated()) return InstallerExitCodes.ElevationRequired;
        ApplicationConfiguration.Initialize();
        try
        {
            if (args is [UnblockCommand, var id])
            {
                var rule = ConnectionBlock.Snapshot().SingleOrDefault(item => item.Id == id);
                if (rule is not null) return ConfirmAndRemove(null, rule);
                Warn(null, "This rule is no longer managed by Whitehat. Check Windows Firewall.", "Remove block");
                return InstallerExitCodes.InstallFailure;
            }
            var connection = ConnectionReview.Resolve([ConnectionReview.Command, .. args[1..]]);
            if (connection is null)
            {
                Warn(null, Stale, DisconnectTitle);
                return InstallerExitCodes.InstallFailure;
            }
            return ConfirmAndDisconnect(null, connection, args[0] == BlockCommand);
        }
        catch (Exception)
        {
            Warn(null, "The request could not be verified. Check Windows Firewall and refresh the list.", "Network action");
            return InstallerExitCodes.InstallFailure;
        }
    }

    private static int ConfirmAndDisconnect(Form? owner, ConnectionReview connection, bool block)
    {
        var title = block ? "Disconnect and block" : DisconnectTitle;
        if (block && ConnectionBlock.Restriction(connection) is { } reason)
        {
            Warn(owner, reason, title);
            return InstallerExitCodes.InstallFailure;
        }
        var impact = block ? BlockScope(connection) :
            "Disconnect this TCP session now? An active transfer may fail. The app can reconnect automatically. This does not block the address.";
        if (!Confirm(owner, Details(connection) + "\n\n" + impact, title))
            return InstallerExitCodes.Cancelled;
        if (block)
        {
            try { ConnectionBlock.Create(connection); }
            catch (Exception)
            {
                Warn(owner, "A new firewall rule could not be verified. Check Blocked connections and Windows Firewall. No separate disconnect was attempted.", title);
                return InstallerExitCodes.InstallFailure;
            }
        }
        try
        {
            connection.Disconnect();
            if (block)
                Info(owner, "The firewall rule was saved and Windows accepted the disconnect request. Effective blocking depends on Windows Firewall and policy.", title);
            return 0;
        }
        catch (Exception)
        {
            Warn(owner, block
                ? "The rule was saved. The connection may already be closed or Windows could not disconnect it. Refresh to check. Use Blocked connections to undo."
                : "Windows could not disconnect the session. The app or connection may have changed, or access was denied.", title);
            return InstallerExitCodes.InstallFailure;
        }
    }

    internal static async Task UnblockAsync(Form owner, ConnectionBlock block)
    {
        const string title = "Remove block";
        try
        {
            if (Installer.IsElevated()) { ConfirmAndRemove(owner, block); return; }
            if (Confirm(owner, RuleDetails(block) + "\n\nRequest administrator approval to remove this one Windows Firewall rule?", title))
                await LaunchNetworkHelperAsync([UnblockCommand, block.Id]);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == InstallerExitCodes.Cancelled) { }
        catch (Exception) { if (!owner.IsDisposed) Warn(owner, "Windows could not open this rule. Refresh the list.", title); }
    }

    private static string RuleDetails(ConnectionBlock block) =>
        $"Outbound TCP to {block.Address} on all ports\n{block.Path}";

    private static int ConfirmAndRemove(Form? owner, ConnectionBlock block)
    {
        const string title = "Remove block";
        if (!Confirm(owner, RuleDetails(block) + "\n\nRemove this Whitehat rule? Other firewall rules stay in effect.", title))
            return InstallerExitCodes.Cancelled;
        try
        {
            block.Remove();
            Info(owner, "The selected Whitehat rule was removed.", title);
            return 0;
        }
        catch (Exception)
        {
            Warn(owner, "The rule may have changed or Windows denied access. Check Windows Firewall.", title);
            return InstallerExitCodes.InstallFailure;
        }
    }

    private static bool StorageAvailable(Form owner)
    {
        if (!PackageRuntime.IsPackaged || PackagedDataFolder.TryEnsureAvailable(out var error)) return true;
        Warn(owner, error, "Quarantine storage unavailable");
        return false;
    }

    internal static async Task QuarantineAsync(Form owner, DesktopProcess process)
    {
        const string title = "End process and quarantine";
        if (!StorageAvailable(owner)) return;
        try
        {
            var hash = await Task.Run(() => ProcessQuarantine.Fingerprint(process));
            if (owner.IsDisposed || !owner.Visible) return;
            if (!Confirm(owner, $"End {process.Name} (PID {process.Pid}) and move this file to quarantine?\n\n{process.Path}\nSHA-256\n{hash}\n\n" +
                "Unsaved work may be lost. This prevents launching this file at its current path. Existing instances, copies or a reinstall may still run. " +
                "To undo, open Processes > Quarantine and restore the file.", title) || !StorageAvailable(owner)) return;
            var result = await Task.Run(() => ProcessQuarantine.EndAndQuarantine(process, hash));
            if (owner.IsDisposed) return;
            if (result.Success) Info(owner, "The selected process ended and its file was quarantined. Open Processes > Quarantine to restore it.", title);
            else Warn(owner, result.Message, title);
        }
        catch (Exception ex) { if (!owner.IsDisposed) Warn(owner, "Quarantine could not be completed. " + ex.Message, title); }
    }

    internal static async Task RestoreAsync(Form owner, QuarantineRecord record)
    {
        const string title = "Restore executable";
        if (!StorageAvailable(owner) || !Confirm(owner,
            $"Restore this executable to its original path?\n\n{record.OriginalPath}\nSHA-256\n{record.Sha256}\n\n" +
            "Only restore a file you trust. It will be able to run again. Whitehat will not launch it.", title)) return;
        try
        {
            if (!StorageAvailable(owner)) return;
            var result = await Task.Run(() => QuarantineManager.Restore(record));
            if (owner.IsDisposed) return;
            if (result.Success) Info(owner, result.Message, title);
            else Warn(owner, result.Message, title);
        }
        catch (Exception ex) { if (!owner.IsDisposed) Warn(owner, "Restore failed. " + ex.Message, title); }
    }

    private static void Info(Form? owner, string message, string title) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Information);


    private static string Details(ConnectionReview c) =>
        $"{c.Owner.Name} (PID {c.Owner.Pid})\nLocal      {c.Local}\nRemote  {c.Remote}\n\n{c.Owner.Path}";

    internal static bool Confirm(Form? owner, string message, string title) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;

    private static void Warn(Form? owner, string message, string title) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
}
