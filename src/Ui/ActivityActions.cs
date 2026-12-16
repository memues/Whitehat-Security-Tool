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

    internal static async Task DisconnectAsync(Form owner, ConnectionReview connection)
    {
        if (connection.Restriction is { } reason)
        {
            Warn(owner, reason, DisconnectTitle);
            return;
        }
        try
        {
            if (Installer.IsElevated())
            {
                ConfirmAndDisconnect(owner, connection);
                return;
            }
            if (!Confirm(owner, Details(connection) + "\n\nRequest Windows administrator approval to disconnect this one connection? " +
                "You will be asked to confirm the exact connection again. Use the same Windows account.", DisconnectTitle)) return;

            var args = connection.ToArguments();
            if (ConnectionReview.Resolve(args) is null)
            {
                Warn(owner, Stale, DisconnectTitle);
                return;
            }
            var self = Environment.ProcessPath;
            if (self is null || !Path.IsPathFullyQualified(self) ||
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
        catch (Win32Exception ex) when (ex.NativeErrorCode == InstallerExitCodes.Cancelled) { }
        catch (Exception)
        {
            if (!owner.IsDisposed) Warn(owner, "Windows could not open the disconnect request. Refresh the list and check your permissions.", DisconnectTitle);
        }
    }

    // Ignore any external identity claims. Windows must report a live,
    // eligible row for this account before the helper can show a prompt.
    internal static int RunDisconnectHelper(string[] args)
    {
        if (ConnectionReview.ParseArguments(args) is null) return InstallerExitCodes.InvalidParameter;
        if (!Installer.IsElevated()) return InstallerExitCodes.ElevationRequired;
        ApplicationConfiguration.Initialize();
        if (ConnectionReview.Resolve(args) is not { } connection)
        {
            Warn(null, Stale, DisconnectTitle);
            return InstallerExitCodes.InstallFailure;
        }
        return ConfirmAndDisconnect(null, connection);
    }

    private static int ConfirmAndDisconnect(Form? owner, ConnectionReview connection)
    {
        if (!Confirm(owner, Details(connection) + "\n\nDisconnect this TCP session now? An active transfer may fail. " +
            "The app can reconnect automatically. This does not block the address.", DisconnectTitle))
            return InstallerExitCodes.Cancelled;
        try
        {
            connection.Disconnect();
            return 0;
        }
        catch (Exception)
        {
            Warn(owner, "Windows could not disconnect the session. The app or connection may have changed, or access was denied.", DisconnectTitle);
            return InstallerExitCodes.InstallFailure;
        }
    }

    private static string Details(ConnectionReview c) =>
        $"{c.Owner.Name} (PID {c.Owner.Pid})\nLocal      {c.Local}\nRemote  {c.Remote}\n\n{c.Owner.Path}";

    internal static bool Confirm(Form? owner, string message, string title) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;

    private static void Warn(Form? owner, string message, string title) =>
        MessageBox.Show(owner, message, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
}
