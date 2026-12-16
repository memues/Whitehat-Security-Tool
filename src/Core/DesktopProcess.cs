// SPDX-License-Identifier: MIT
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;
using FilePath = System.IO.Path;

namespace WhitehatSecurity.Core;

/// <summary>A point-in-time display row. A PID alone never authorizes an action.</summary>
internal sealed record DesktopProcess(
    int Pid, string Name, long StartedUtcTicks, string Path, long WorkingSetBytes, string? Restriction)
{
    public bool CanAct => Restriction is null;

    private const uint QueryLimited = 0x1000, Synchronize = 0x100000, Terminate = 1;
    private const uint TokenQuery = 8, WaitTimeout = 258;
    private const int TokenSessionId = 12, TokenElevation = 20, TokenUIAccess = 26;
    private const int ProcessProtectionLevelInfo = 7;
    private const uint NoProtection = 0xfffffffe;
    private const string Unverified = "Windows could not verify this process. It may have exited or access was denied.";

    private static readonly SecurityIdentifier Interactive = new(WellKnownSidType.InteractiveSid, null);
    private static readonly SecurityIdentifier Service = new(WellKnownSidType.ServiceSid, null);
    private static readonly string WindowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "System", "Registry", "smss", "csrss", "wininit", "winlogon", "services", "lsass",
        "svchost", "dwm", "explorer", "sihost", "taskhostw", "ShellExperienceHost", "StartMenuExperienceHost",
        "SecurityHealthService", "SecurityHealthSystray", "SecHealthUI", "MsMpEng", "NisSrv", "MsSense",
        "MpDefenderCoreService", "SgrmBroker", "WhitehatSecurity",
    };

    public static DesktopProcess[] Snapshot()
    {
        var processes = Process.GetProcesses();
        try
        {
            var rows = new DesktopProcess[processes.Length];
            for (int i = 0; i < processes.Length; i++)
            {
                var p = processes[i];
                // Cached enumeration data is for display only, including inaccessible processes.
                rows[i] = Inspect(p.Id, p.ProcessName, p.WorkingSet64);
            }
            return rows;
        }
        finally
        {
            foreach (var process in processes) process.Dispose();
        }
    }

    public static DesktopProcess Inspect(int pid) => Inspect(pid, $"PID {pid}", 0);

    private static DesktopProcess Inspect(int pid, string fallbackName, long memory)
    {
        if (pid <= 4)
            return new(pid, fallbackName, 0, "", memory, "Windows system process.");
        using var handle = OpenProcess(QueryLimited | Synchronize, false, pid);
        return Read(handle, pid, fallbackName, memory);
    }

    private static DesktopProcess Read(SafeProcessHandle handle, int pid, string name, long memory)
    {
        string path = "";
        long started = 0;
        try
        {
            if (!handle.IsInvalid && GetProcessTimes(handle, out long created, out long exited, out _, out _)
                && created > 0 && exited == 0)
            {
                started = DateTime.FromFileTimeUtc(created).Ticks;
                path = ImagePath(handle);
                if (memory == 0 && K32GetProcessMemoryInfo(handle, out var counters, Marshal.SizeOf<MemoryCounters>()))
                    memory = (long)counters.WorkingSetSize;
                if (FilePath.IsPathFullyQualified(path) && !string.IsNullOrWhiteSpace(FilePath.GetFileName(path)))
                {
                    name = FilePath.GetFileNameWithoutExtension(path);
                    var restriction = CheckAccess(handle, pid, name, path);
                    if (WaitForSingleObject(handle, 0) == WaitTimeout)
                        return new(pid, name, started, path, memory, restriction);
                }
            }
        }
        catch (Exception error) when (error is Win32Exception or SecurityException
            or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
        {
            // A disappearing process or unreadable token stays visible but read-only.
        }
        return new(pid, name, started, path, memory, Unverified);
    }

    private static string? CheckAccess(SafeProcessHandle handle, int pid, string name, string path)
    {
        if (pid == Environment.ProcessId || path.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            return "Whitehat cannot act on itself.";
        if (string.IsNullOrWhiteSpace(name) || string.IsNullOrEmpty(WindowsDirectory)) return Unverified;
        if (ReservedNames.Contains(name) || path.StartsWith(WindowsDirectory + @"\", StringComparison.OrdinalIgnoreCase))
            return "Windows and security components are read-only.";
        if (!IsProcessCritical(handle, out bool critical) ||
            !GetProcessInformation(handle, ProcessProtectionLevelInfo, out uint level, sizeof(uint)))
            return Unverified;
        if (critical || level != NoProtection) return "Critical or protected process.";

        if (!OpenProcessToken(handle, TokenQuery, out var token)) return Unverified;
        using (token)
        {
            if (!TokenValue(token, TokenSessionId, out int session) ||
                !TokenValue(token, TokenElevation, out int elevated) ||
                !TokenValue(token, TokenUIAccess, out int uiAccess)) return Unverified;
            if (session <= 0 || !ProcessIdToSessionId(Environment.ProcessId, out int current) || session != current)
                return "Service or another Windows session.";
            if (elevated != 0 || uiAccess != 0) return "Privileged process.";

            using var caller = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
            using var owner = new WindowsIdentity(token.DangerousGetHandle());
            if (caller.User is null || owner.User is null || !caller.User.Equals(owner.User))
                return "Another Windows user.";
            // Session zero covers system services. Require an interactive logon
            // as well, excluding service, batch and unidentified logons.
            if (owner.IsSystem || owner.Groups is not { } groups ||
                !groups.Contains(Interactive) || groups.Contains(Service))
                return "Only interactive desktop applications are eligible.";
        }
        return null;
    }

    private static bool TokenValue(SafeAccessTokenHandle token, int kind, out int value) =>
        GetTokenInformation(token, kind, out value, sizeof(int), out int size) && size == sizeof(int);

    private static string ImagePath(SafeProcessHandle handle)
    {
        int length = 512;
        var result = new StringBuilder(length);
        if (QueryFullProcessImageName(handle, 0, result, ref length)) return result.ToString();
        if (Marshal.GetLastWin32Error() != 122) return ""; // ERROR_INSUFFICIENT_BUFFER
        length = 32768;
        result = new StringBuilder(length);
        return QueryFullProcessImageName(handle, 0, result, ref length) ? result.ToString() : "";
    }

    private bool Matches(SafeProcessHandle handle)
    {
        var live = Read(handle, Pid, "", 0);
        return live.CanAct && StartedUtcTicks == live.StartedUtcTicks &&
            string.Equals(Path, live.Path, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(Name, live.Name, StringComparison.OrdinalIgnoreCase);
    }

    public bool StillEligible()
    {
        if (!CanAct || Pid <= 4 || StartedUtcTicks <= 0) return false;
        using var handle = OpenProcess(QueryLimited | Synchronize, false, Pid);
        return Matches(handle);
    }

    /// <summary>Call only after the user confirms the displayed process identity.</summary>
    public void End()
    {
        if (!CanAct || Pid <= 4 || StartedUtcTicks <= 0)
            throw new InvalidOperationException(Restriction ?? Unverified);
        // Validate and act on one kernel object. Never follow a reused PID,
        // terminate children, enable privileges, or retry with elevation.
        using var handle = OpenProcess(QueryLimited | Synchronize | Terminate, false, Pid);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!Matches(handle)) throw new InvalidOperationException("The process changed or is no longer eligible.");
        if (!TerminateProcess(handle, 1)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryCounters
    {
        public uint Size, PageFaultCount;
        public nuint PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage, QuotaPagedPoolUsage;
        public nuint QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage, PagefileUsage, PeakPagefileUsage;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags, StringBuilder path, ref int length);
    [DllImport("kernel32.dll")]
    private static extern bool K32GetProcessMemoryInfo(SafeProcessHandle process, out MemoryCounters counters, int size);
    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll")]
    private static extern bool IsProcessCritical(SafeProcessHandle process, out bool critical);
    [DllImport("kernel32.dll")]
    private static extern bool GetProcessInformation(SafeProcessHandle process, int kind, out uint value, int size);
    [DllImport("kernel32.dll")]
    private static extern bool ProcessIdToSessionId(int pid, out int session);
    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(SafeProcessHandle handle, uint access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll")]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int kind, out int value, int size, out int returned);
    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);
}
