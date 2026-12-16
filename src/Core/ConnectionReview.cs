// SPDX-License-Identifier: MIT
using System.Buffers.Binary;
using System.ComponentModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WhitehatSecurity.Native;

namespace WhitehatSecurity.Core;

/// <summary>One local TCP row. Only the interactive helper may disconnect it.</summary>
internal sealed record ConnectionReview(DesktopProcess Owner, IPEndPoint Local, IPEndPoint Remote, string State)
{
    internal const string Command = "--disconnect-tcp";

    // TcpTable normalizes IPv4-mapped IPv6 addresses for display. Preserve
    // the original table family so those rows remain read-only.
    internal bool IsIPv6 { get; init; }

    internal string? Restriction
    {
        get
        {
            if (IsIPv6 || Local.AddressFamily != AddressFamily.InterNetwork ||
                Remote.AddressFamily != AddressFamily.InterNetwork)
                return "IPv6 connections are view-only.";
            if (State != nameof(MibTcpState.Established))
                return "Only established TCP connections can be disconnected.";
            if (Local.Port == 0 || Remote.Port == 0 ||
                Local.Address.Equals(IPAddress.Any) || Remote.Address.Equals(IPAddress.Any))
                return "Windows could not verify both endpoints.";
            if (!Owner.CanAct) return Owner.Restriction;
            return Owner.Pid <= 0 || Owner.StartedUtcTicks <= 0
                ? "Windows could not verify the owning process." : null;
        }
    }

    internal static ConnectionReview[] Snapshot()
    {
        var rows = TcpTable.Query(TcpTableClass.OwnerPidConnections);
        var owners = new Dictionary<int, DesktopProcess>();
        var result = new List<ConnectionReview>(rows.Count);
        foreach (var row in rows)
        {
            if (row.State == MibTcpState.Listen) continue;
            if (!owners.TryGetValue(row.Pid, out var owner))
                owners[row.Pid] = owner = InspectOwner(row.Pid);

            result.Add(new ConnectionReview(owner, new(row.LocalAddress, row.LocalPort),
                new(row.RemoteAddress, row.RemotePort), row.State.ToString()) { IsIPv6 = row.IsIPv6 });
        }
        return result.ToArray();
    }

    private static DesktopProcess InspectOwner(int pid)
    {
        try { return DesktopProcess.Inspect(pid); }
        catch (Exception ex) when (ex is Win32Exception or ArgumentException or InvalidOperationException
            or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // A process can exit or become inaccessible during enumeration.
            return new(pid, "Unavailable", 0, string.Empty, 0, "Windows could not verify the owning process.");
        }
    }

    internal string[] ToArguments()
    {
        if (Restriction is { } reason) throw new InvalidOperationException(reason);
        return [Command, Owner.Pid.ToString(CultureInfo.InvariantCulture),
            Owner.StartedUtcTicks.ToString(CultureInfo.InvariantCulture), Local.ToString(), Remote.ToString()];
    }

    internal static (int Pid, long StartedUtcTicks, IPEndPoint Local, IPEndPoint Remote)?
        ParseArguments(string[] args)
    {
        if (args is not [Command, { Length: > 0 and <= 10 } pidText, { Length: > 0 and <= 19 } ticksText,
                { Length: >= 9 and <= 21 } localText, { Length: >= 9 and <= 21 } remoteText] ||
            !int.TryParse(pidText, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) ||
            !long.TryParse(ticksText, NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) ||
            pid <= 0 || ticks <= 0 || ticks > DateTime.MaxValue.Ticks ||
            pidText != pid.ToString(CultureInfo.InvariantCulture) ||
            ticksText != ticks.ToString(CultureInfo.InvariantCulture) ||
            ParseEndpoint(localText) is not { } local || ParseEndpoint(remoteText) is not { } remote)
            return null;
        return (pid, ticks, local, remote);
    }

    private static IPEndPoint? ParseEndpoint(string text) =>
        IPEndPoint.TryParse(text, out var endpoint) &&
        endpoint.AddressFamily == AddressFamily.InterNetwork && endpoint.Port > 0 &&
        !endpoint.Address.Equals(IPAddress.Any) && endpoint.ToString() == text ? endpoint : null;

    // Reconstruct the display and confirmation from Windows, never from
    // command-line claims about the process name, owner or privilege level.
    internal static ConnectionReview? Resolve(string[] args)
    {
        if (ParseArguments(args) is not { } request) return null;
        var owner = InspectOwner(request.Pid);
        if (!owner.CanAct || owner.Pid != request.Pid || owner.StartedUtcTicks != request.StartedUtcTicks)
            return null;
        var selection = new ConnectionReview(owner, request.Local, request.Remote, nameof(MibTcpState.Established));
        return selection.Matches(TcpTable.QueryIPv4(TcpTableClass.OwnerPidConnections)) ? selection : null;
    }

    internal bool Matches(IReadOnlyList<TcpEndpointRow> rows) => FindUniqueRow(rows) is not null;

    private TcpEndpointRow? FindUniqueRow(IReadOnlyList<TcpEndpointRow> rows)
    {
        if (Restriction is not null) return null;
        TcpEndpointRow? match = null;
        foreach (var row in rows)
        {
            if (row.IsIPv6 || row.LocalPort != Local.Port || row.RemotePort != Remote.Port ||
                !row.LocalAddress.Equals(Local.Address) || !row.RemoteAddress.Equals(Remote.Address)) continue;
            // SetTcpEntry identifies a connection by endpoints alone. Fail
            // closed on duplicate tuples, a changed owner or a changed state.
            if (match.HasValue || row.Pid != Owner.Pid || row.State != MibTcpState.Established) return null;
            match = row;
        }
        return match;
    }

    internal void Disconnect()
    {
        if (!Installer.IsElevated()) throw new Win32Exception(InstallerExitCodes.ElevationRequired);
        if (Restriction is { } reason) throw new InvalidOperationException(reason);
        if (!Owner.StillEligible() ||
            FindUniqueRow(TcpTable.QueryIPv4(TcpTableClass.OwnerPidConnections)) is not { } row)
            throw new InvalidOperationException("The connection or its owner changed. Refresh the list and try again.");

        // Use only the freshly verified native row. No wildcard, loop or retry.
        var entry = new MibTcpRow
        {
            State = MibTcpState.DeleteTcb,
            LocalAddress = BitConverter.ToUInt32(row.LocalAddress.GetAddressBytes()),
            LocalPort = BinaryPrimitives.ReverseEndianness(checked((ushort)row.LocalPort)),
            RemoteAddress = BitConverter.ToUInt32(row.RemoteAddress.GetAddressBytes()),
            RemotePort = BinaryPrimitives.ReverseEndianness(checked((ushort)row.RemotePort)),
        };
        var error = SetTcpEntry(in entry);
        if (error != 0) throw new Win32Exception((int)error);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRow
    {
        public MibTcpState State;
        public uint LocalAddress, LocalPort, RemoteAddress, RemotePort;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint SetTcpEntry(in MibTcpRow row);
}
