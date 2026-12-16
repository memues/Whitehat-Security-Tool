// SPDX-License-Identifier: MIT
using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace WhitehatSecurity.Core;

/// <summary>One confirmed desktop application. No launch watcher, service or elevation.</summary>
internal static class ProcessQuarantine
{
    private const string Changed = "The selected application changed or is no longer available. Refresh the list.";
    private const string PrivateOnly = "Use a user-owned EXE and private recovery folder in your local Windows profile.";
    private const string NormalLaunch = "Open Whitehat without administrator rights for this action.";
    private const string UnsafeFile = "Linked, shared, protected or unverifiable files cannot be quarantined.";
    private static readonly string Profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private static readonly string WindowsRoot = Path.GetPathRoot(Environment.SystemDirectory) ?? "";
    private static readonly string Local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    // UI selection check. The expensive content check runs only on request.
    internal static string? Restriction(DesktopProcess process)
    {
        try
        {
            if (!process.CanAct) return process.Restriction;
            if (process.Pid <= 4 || process.Pid == Environment.ProcessId || process.StartedUtcTicks <= 0)
                return Changed;
            if (!IsExecutablePath(process.Path)) return PrivateOnly;
            if (Installer.IsElevated()) return NormalLaunch;
            using var target = OpenTarget(process);
            using var file = OpenPrivateFile(process.Path, move: false, process.StartedUtcTicks);
            return null;
        }
        catch (InvalidOperationException ex) { return ex.Message; }
        catch (Exception) { return UnsafeFile; }
    }

    internal static string Fingerprint(DesktopProcess process)
    {
        if (Restriction(process) is { } reason) throw new InvalidOperationException(reason);
        CheckRecoveryDirectory();
        using var file = OpenPrivateFile(process.Path, move: false, process.StartedUtcTicks);
        var hash = Hash(file);
        if (!process.StillEligible()) throw new InvalidOperationException(Changed);
        return hash;
    }

    internal static QuarantineResult EndAndQuarantine(DesktopProcess process, string expectedHash)
    {
        var ended = false;
        try
        {
            if (expectedHash is not { Length: 64 } || !expectedHash.All(Uri.IsHexDigit))
                return new(false, "A confirmed SHA-256 digest is required.");
            if (Restriction(process) is { } reason) return new(false, reason);
            using var target = OpenTarget(process);
            CheckRecoveryDirectory();
            Directory.CreateDirectory(Paths.QuarantineDir);
            CheckRecoveryDirectory();

            // Acquire rename permission before ending anything. Keep this exact
            // file open without sharing write or delete access through the move.
            using var file = OpenPrivateFile(process.Path, move: true, process.StartedUtcTicks);
            if (!string.Equals(Hash(file), expectedHash, StringComparison.OrdinalIgnoreCase))
                return new(false, "The file changed after confirmation. The process was left alone.");
            if (!process.StillEligible() || WaitForSingleObject(target, 0) != 258)
                return new(false, Changed);
            process.End(); // Validates the actual termination handle again.
            if (WaitForSingleObject(target, 5000) != 0)
                return new(false, "The end request was sent, but exit could not be confirmed. The file was not moved.");
            ended = true;
            var result = QuarantineManager.Quarantine(process.Path, file, expectedHash);
            return result with
            {
                Message = result.Success
                    ? "The process ended. Its executable is in recoverable quarantine. Copies or reinstalls can still run."
                    : "The process ended. Relaunch prevention was not confirmed. " + result.Message
            };
        }
        catch (Exception ex)
        {
            return new(false, (ended ? "The process ended, but quarantine failed. " : "The request failed. ") + ex.Message);
        }
    }

    private static SafeProcessHandle OpenTarget(DesktopProcess process)
    {
        const uint queryLimited = 0x1000, synchronize = 0x100000;
        const int noPackage = 15700;
        var handle = OpenProcess(queryLimited | synchronize, false, process.Pid);
        uint size = 0;
        if (!handle.IsInvalid && GetPackageFullName(handle, ref size, IntPtr.Zero) == noPackage &&
            process.StillEligible() && WaitForSingleObject(handle, 0) == 258) return handle;
        handle.Dispose();
        throw new InvalidOperationException("Packaged, changed or inaccessible processes cannot be quarantined.");
    }

    internal static QuarantineRecord[] Snapshot()
    {
        if (!Directory.Exists(Paths.QuarantineDir)) return [];
        CheckRecoveryDirectory();
        var result = new List<QuarantineRecord>();
        foreach (var manifest in Directory.EnumerateFiles(Paths.QuarantineDir, "*.json"))
        {
            try
            {
                if (ReadRecord(manifest) is { } record) result.Add(record);
            }
            catch (Exception) { /* Skip a single inaccessible or invalid record. */ }
        }
        return result.OrderByDescending(r => r.CreatedUtc).ToArray();
    }

    private static QuarantineRecord? ReadRecord(string manifest)
    {
        var id = Path.GetFileNameWithoutExtension(manifest);
        if (!Guid.TryParseExact(id, "N", out _)) return null;
        using var metadata = OpenPrivateFile(manifest, move: false);
        if (metadata.Length is <= 0 or > 65536) return null;
        var record = JsonSerializer.Deserialize<QuarantineRecord>(metadata);
        if (record is not { ProcessExecutable: true } || record.Id != id ||
            record.CreatedUtc == default || !IsExecutablePath(record.OriginalPath) ||
            record.QuarantinePath != Path.Combine(Paths.QuarantineDir, id + ".quarantine") ||
            !QuarantineManager.IsValidRecord(record, out _)) return null;
        using var payload = OpenPrivateFile(record.QuarantinePath, move: false);
        return record;
    }

    internal static QuarantineResult Restore(QuarantineRecord record)
    {
        try
        {
            if (Installer.IsElevated()) return new(false, NormalLaunch);
            CheckRecoveryDirectory();
            if (!Guid.TryParseExact(record.Id, "N", out _)) return new(false, "Invalid recovery ID.");
            var manifest = Path.Combine(Paths.QuarantineDir, record.Id + ".json");
            if (record != ReadRecord(manifest)) return new(false, "The recovery record changed or is unavailable.");
            if (Path.Exists(record.OriginalPath))
                return new(false, "The original path is occupied. Restore will not replace an existing file.");
            if (!Directory.Exists(Path.GetDirectoryName(record.OriginalPath)))
                return new(false, "The original folder is missing. Recreate the folder before restoring the file.");
            using var file = OpenPrivateFile(record.QuarantinePath, move: true);
            if (!string.Equals(Hash(file), record.Sha256, StringComparison.OrdinalIgnoreCase))
                return new(false, "The quarantined executable changed. Restore was cancelled.");
            MoveVerified(file, record.QuarantinePath, record.OriginalPath);
            try { File.Delete(manifest); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            return new(true, $"Restored {record.OriginalPath}. The application was not started.", record);
        }
        catch (Exception ex) { return new(false, $"Restore failed. {ex.Message}"); }
    }

    private static bool Under(string path, string root) => !string.IsNullOrWhiteSpace(root) &&
        path.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    private static bool IsProfilePath(string path) =>
        !string.IsNullOrEmpty(path) && WindowsRoot.Length == 3 && Profile.Length > 3 &&
        Under(path, Profile) && Under(path, WindowsRoot) && new DriveInfo(WindowsRoot).DriveType == DriveType.Fixed &&
        !path.AsSpan(2).Contains(':') && !path.Contains('%') && path == Path.GetFullPath(path) &&
        !path.Split('\\').Any(part => part.EndsWith(' ') || part.EndsWith('.')) &&
        !Under(path, Environment.GetFolderPath(Environment.SpecialFolder.Windows)) &&
        !Under(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)) &&
        !Under(path, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)) &&
        !Under(path, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)) &&
        !Under(path, Path.Combine(Local, "Packages")) && !Under(path, Path.Combine(Local, "Microsoft", "WindowsApps")) &&
        !Under(path, Environment.GetEnvironmentVariable("OneDrive") ?? "") &&
        !Under(path, Environment.GetEnvironmentVariable("OneDriveCommercial") ?? "") &&
        !Under(path, Environment.GetEnvironmentVariable("OneDriveConsumer") ?? "");

    private static bool IsExecutablePath(string path) =>
        IsProfilePath(path) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        !Under(path, Paths.QuarantineDir) && !ThreatPath.IsProtectedSystemPath(path) &&
        !ThreatPath.ContainsReparsePoint(path);

    private static void CheckRecoveryDirectory()
    {
        var dir = Paths.QuarantineDir;
        if (!IsProfilePath(dir) || ThreatPath.ContainsReparsePoint(dir))
            throw new InvalidOperationException(PrivateOnly);
        CheckDirectory(Directory.Exists(dir) ? dir : Path.GetDirectoryName(dir)!, privateStorage: true);
    }

    private static void CheckDirectory(string dir, bool privateStorage = false)
    {
        if (!Directory.Exists(dir) || ThreatPath.ContainsReparsePoint(dir))
            throw new InvalidOperationException(PrivateOnly);
        VerifyAccess(new DirectoryInfo(dir).GetAccessControl(), requireOwner: false, privateStorage);
    }

    private static void VerifyAccess(FileSystemSecurity access, bool requireOwner, bool privateStorage = false)
    {
        using var current = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var user = current.User ?? throw new InvalidOperationException(PrivateOnly);
        var owner = access.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner is null || (!owner.Equals(user) && (requireOwner || !Trusted(owner))))
            throw new InvalidOperationException(PrivateOnly);
        // Downloads may grant a sandbox read-only access. Require exclusive
        // modification rights there and private access to the recovery folder.
        var shared = FileSystemRights.Write |
            FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        if (privateStorage) shared |= FileSystemRights.ReadData;
        foreach (FileSystemAccessRule rule in access.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & shared) == 0 ||
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (!user.Equals(sid) && !Trusted(sid)) throw new InvalidOperationException(PrivateOnly);
        }
        static bool Trusted(SecurityIdentifier sid) => sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
    }

    private static FileStream OpenPrivateFile(string path, bool move, long startedUtcTicks = 0)
    {
        if (!IsProfilePath(path) || ThreatPath.ContainsReparsePoint(path)) throw new InvalidOperationException(UnsafeFile);
        CheckDirectory(Path.GetDirectoryName(path)!);
        const uint read = 0x80000000, delete = 0x10000, openExisting = 3, openReparsePoint = 0x00200000;
        var handle = CreateFileW(path, read | (move ? delete : 0), FileShare.Read, IntPtr.Zero,
            openExisting, openReparsePoint, IntPtr.Zero);
        try
        {
            if (handle.IsInvalid) throw new InvalidOperationException("Windows could not open the file privately. It may be locked.");
            VerifyHandle(handle, path, startedUtcTicks);
            var stream = new FileStream(handle, FileAccess.Read);
            try { VerifyAccess(stream.GetAccessControl(), requireOwner: true); return stream; }
            catch { stream.Dispose(); throw; }
        }
        catch { handle.Dispose(); throw; }
    }

    private static void VerifyHandle(SafeFileHandle handle, string path, long startedUtcTicks = 0)
    {
        var final = new StringBuilder(32768);
        var length = GetFinalPathNameByHandleW(handle, final, final.Capacity, 0);
        if (length == 0 || length >= final.Capacity ||
            !PackagedDataFolder.MatchesCanonicalDirectory(path, final.ToString()) ||
            !GetFileInformationByHandle(handle, out var info) || info.Links != 1 ||
            (info.Attributes & (FileAttributes.ReparsePoint | FileAttributes.Directory |
                FileAttributes.System | FileAttributes.Offline | FileAttributes.ReadOnly)) != 0)
            throw new InvalidOperationException(UnsafeFile);
        // An updater may have installed another file at the running image's
        // path. Refuse files created or changed after the selected launch.
        if (startedUtcTicks > 0 &&
            (Ticks(info.Created) > startedUtcTicks || Ticks(info.Written) > startedUtcTicks))
            throw new InvalidOperationException(Changed);
        static long Ticks(System.Runtime.InteropServices.ComTypes.FILETIME time) =>
            DateTime.FromFileTimeUtc(((long)time.dwHighDateTime << 32) | (uint)time.dwLowDateTime).Ticks;
    }

    internal static string Hash(FileStream file)
    {
        file.Position = 0;
        return Convert.ToHexString(SHA256.HashData(file));
    }

    // FILE_RENAME_INFO with ReplaceIfExists=false. Rename the open file on
    // the same volume. A path-based copy/delete fallback could move a swap.
    internal static void MoveVerified(FileStream file, string source, string destination)
    {
        if (!IsProfilePath(destination) || ThreatPath.ContainsReparsePoint(destination))
            throw new InvalidOperationException(PrivateOnly);
        CheckDirectory(Path.GetDirectoryName(destination)!);
        VerifyHandle(file.SafeFileHandle, source);
        VerifyAccess(file.GetAccessControl(), requireOwner: true);
        const int fileRenameInfo = 3;
        var lengthOffset = 2 * IntPtr.Size;
        var name = MemoryMarshal.AsBytes(destination.AsSpan());
        var buffer = new byte[lengthOffset + sizeof(uint) + name.Length + sizeof(char)];
        BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(lengthOffset), name.Length);
        name.CopyTo(buffer.AsSpan(lengthOffset + sizeof(uint)));
        if (!SetFileInformationByHandle(file.SafeFileHandle, fileRenameInfo, buffer, buffer.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
    {
        public FileAttributes Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }

    [DllImport("kernel32.dll")]
    private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern int GetPackageFullName(SafeProcessHandle process, ref uint length, IntPtr value);
    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle process, uint milliseconds);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, FileShare share,
        IntPtr attributes, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder path, int length, uint flags);
    [DllImport("kernel32.dll")]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation file);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] data, int length);
}
