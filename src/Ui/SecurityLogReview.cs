// SPDX-License-Identifier: MIT
using System.ComponentModel;
using System.Diagnostics;
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

/// <summary>One interactive review. No options, scripts, file paths or return channel.</summary>
internal static class SecurityLogReview
{
    internal const string Command = "--review-security-log";
    private const string Title = "Whitehat Security Tool  •  Security log review";

    // Intercept malformed combinations before any setup, silent or dashboard dispatch.
    internal static int? ValidateCommand(string[] args, bool elevated)
    {
        if (!args.Any(a => a.StartsWith(Command, StringComparison.OrdinalIgnoreCase))) return null;
        if (args is not [Command]) return InstallerExitCodes.InvalidParameter;
        return elevated ? 0 : InstallerExitCodes.ElevationRequired;
    }

    internal static bool MayRequestApproval(Exception exception, bool elevated) =>
        !elevated && SecurityLogSummary.IsAccessDenied(exception);

    internal static async Task ReviewAsync(Form owner, Button action)
    {
        if (!action.Enabled) return;
        action.Enabled = false;
        var caption = action.Text;
        action.Text = "Reading…";
        try
        {
            SecurityLogSummary summary;
            try
            {
                summary = await SecurityLogSummary.ReadAsync();
            }
            catch (Exception ex) when (MayRequestApproval(ex, Installer.IsElevated()))
            {
                if (owner.IsDisposed || !owner.Visible) return;
                if (!Confirm(owner, "Windows denied access to the Security log. Request administrator approval for one read?"))
                    return;

                // Relaunch only the running apphost, never an executable from PATH or a setting.
                var self = Environment.ProcessPath;
                if (self is null || !Path.IsPathFullyQualified(self) ||
                    System.Reflection.Assembly.GetEntryAssembly() != typeof(SecurityLogReview).Assembly)
                    throw new InvalidOperationException();
                using var child = Process.Start(new ProcessStartInfo
                {
                    FileName = self,
                    WorkingDirectory = Path.GetDirectoryName(self)!,
                    Arguments = Command,
                    UseShellExecute = true,
                    Verb = "runas",
                }) ?? throw new InvalidOperationException();
                await child.WaitForExitAsync();
                if (child.ExitCode is not (0 or InstallerExitCodes.Cancelled or InstallerExitCodes.InstallFailure))
                    throw new InvalidOperationException();
                return;
            }
            if (!owner.IsDisposed && owner.Visible) ShowSummary(owner, summary);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == InstallerExitCodes.Cancelled)
        {
            // User declined UAC. No retries or fallback to another program.
        }
        catch (Exception)
        {
            if (!owner.IsDisposed && owner.Visible) ShowFailure(owner);
        }
        finally
        {
            if (!action.IsDisposed)
            {
                action.Text = caption;
                action.Enabled = true;
            }
        }
    }

    // Also require interactive confirmation on a direct invocation of the helper.
    internal static int RunElevated()
    {
        if (!Installer.IsElevated()) return InstallerExitCodes.ElevationRequired;
        if (!Confirm(null, "Read the Windows Security log once with administrator access?"))
            return InstallerExitCodes.Cancelled;
        try
        {
            ShowSummary(null, SecurityLogSummary.ReadAsync().GetAwaiter().GetResult());
            return 0;
        }
        catch (Exception)
        {
            ShowFailure(null);
            return InstallerExitCodes.InstallFailure;
        }
    }

    private static bool Confirm(IWin32Window? owner, string prompt) =>
        MessageBox.Show(owner, prompt + "\n\n" +
            "Count remote desktop logons, failed logons and new accounts on this PC over the last 24 hours. " +
            "Only the newest 500 matching events are included.\n\n" +
            "The review shows totals here without saving them or changing settings. Monitoring keeps its existing permissions.",
            Title, MessageBoxButtons.YesNo, MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2) == DialogResult.Yes;

    internal static string Describe(SecurityLogSummary summary) =>
        "Windows Security log  •  Last 24 hours\n\n" +
        $"Remote desktop logons  ·  {summary.RemoteLogons:N0}\n" +
        $"Failed logons  ·  {summary.FailedLogons:N0}\n" +
        $"New accounts  ·  {summary.AccountsCreated:N0}\n\n" +
        (summary.LimitReached ? "Showing the newest 500 matches. Earlier events may be omitted.\n\n" : "") +
        "Counts depend on Windows auditing and log retention. This review does not change live monitoring.";

    private static void ShowSummary(IWin32Window? owner, SecurityLogSummary summary) =>
        MessageBox.Show(owner, Describe(summary), Title, MessageBoxButtons.OK, MessageBoxIcon.Information);

    private static void ShowFailure(IWin32Window? owner) =>
        MessageBox.Show(owner, "The Security log review could not finish. Access may be restricted by Windows policy " +
            "or the log may be unavailable. No totals were saved.", Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
}
