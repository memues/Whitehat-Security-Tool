// SPDX-License-Identifier: MIT
using System.Collections;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using FilePath = System.IO.Path;

namespace WhitehatSecurity.Core;

/// <summary>One persistent outbound TCP rule for one executable and one IPv4 host.</summary>
internal sealed record ConnectionBlock(string Path, IPAddress Address, string Id)
{
    internal const string Prefix = "Whitehat Security Tool - TCP block - ";
    private const string Group = "Whitehat Security Tool";
    private const string Description = "Whitehat Security Tool: user-confirmed outbound TCP block for one application and one IPv4 address.";
    private const int Tcp = 6, Outbound = 2, Block = 0, AllProfiles = int.MaxValue;
    private string RuleName => Prefix + Id;

    internal static bool IsId(string? id) => id is { Length: 64 } && id.All(char.IsAsciiHexDigitUpper);

    // Windows executable paths are case insensitive. The separator cannot
    // occur in either input. The hash identifies the scope, not authorization.
    internal static string ComputeId(string path, IPAddress address) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(path.ToUpperInvariant() + "\n" + address)));

    private static bool ExactPath(string? path)
    {
        // Accept only a literal drive-qualified executable path. Removal must
        // still work after the selected application is moved or uninstalled.
        if (path is not { Length: >= 8 and < 260 } || !char.IsAsciiLetter(path[0]) ||
            path[1] != ':' || path[2] != '\\' || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            path.IndexOfAny(['%', '*', '?', '/', ':', '"', '<', '>', '|', ';', ','], 2) >= 0 ||
            path.Any(char.IsControl) || FilePath.GetFileNameWithoutExtension(path).Length == 0)
            return false;
        return path[3..].Split('\\').All(s => s.Length > 0 && s[^1] is not ('.' or ' ')) &&
            FilePath.GetFullPath(path) == path;
    }

    private static bool IsUnicast(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork &&
        address.GetAddressBytes() is not ([0 or 127 or >= 224, ..] or [169, 254, ..]);

    internal static string? Restriction(ConnectionReview c)
    {
        if (c.Restriction is { } reason) return reason;
        if (!ExactPath(c.Owner.Path)) return "A literal, fully qualified executable path is required.";
        if (!IsUnicast(c.Remote.Address) || !IsUnicast(c.Local.Address) || c.Local.Address.Equals(c.Remote.Address))
            return "Choose a connection to a single remote IPv4 host.";
        return null;
    }

    private static IPAddress? SingleHost(string? text)
    {
        if (text is not { Length: >= 7 and <= 31 }) return null;
        int slash = text.IndexOf('/');
        if (slash >= 0)
        {
            if (text[slash..] is not ("/255.255.255.255" or "/32")) return null;
            text = text[..slash];
        }
        return IPAddress.TryParse(text, out var address) && IsUnicast(address) && address.ToString() == text
            ? address : null;
    }

    internal static ConnectionBlock? ParseRule(string? name, string? path, string? remoteAddresses)
    {
        if (name is null || !name.StartsWith(Prefix, StringComparison.Ordinal) ||
            !IsId(name[Prefix.Length..]) || !ExactPath(path) || SingleHost(remoteAddresses) is not { } address)
            return null;
        var id = ComputeId(path!, address);
        return name == Prefix + id ? new(path!, address, id) : null;
    }

    private static ConnectionBlock? ReadOwned(object item)
    {
        dynamic rule = item;
        var block = ParseRule((string?)rule.Name, (string?)rule.ApplicationName, (string?)rule.RemoteAddresses);
        if (block is null || (string?)rule.Grouping != Group || (string?)rule.Description != Description ||
            !(bool)rule.Enabled || (int)rule.Direction != Outbound || (int)rule.Action != Block ||
            (int)rule.Protocol != Tcp || (int)rule.Profiles != AllProfiles ||
            (string?)rule.LocalAddresses != "*" || (string?)rule.LocalPorts != "*" ||
            (string?)rule.RemotePorts != "*" || (string?)rule.InterfaceTypes != "All" ||
            rule.Interfaces is not null || (bool)rule.EdgeTraversal || (int)rule.EdgeTraversalOptions != 0 ||
            (int)rule.SecureFlags != 0 || !string.IsNullOrEmpty((string?)rule.ServiceName) ||
            !string.IsNullOrEmpty((string?)rule.IcmpTypesAndCodes) ||
            !string.IsNullOrEmpty((string?)rule.LocalAppPackageId) ||
            !string.IsNullOrEmpty((string?)rule.LocalUserOwner) ||
            !string.IsNullOrEmpty((string?)rule.LocalUserAuthorizedList) ||
            !string.IsNullOrEmpty((string?)rule.RemoteUserAuthorizedList) ||
            !string.IsNullOrEmpty((string?)rule.RemoteMachineAuthorizedList))
            return null;
        return block;
    }

    internal static ConnectionBlock[] Snapshot()
    {
        using var firewall = new Firewall();
        return Scan(firewall.Rules);
    }

    // Remove operates by name, so even a valid entry with a second matching
    // name is ambiguous. Never offer it for removal or overwrite it on Add.
    private static ConnectionBlock[] Scan(object rules, ConnectionBlock? proposed = null)
    {
        var matches = new Dictionary<string, ConnectionBlock?>(StringComparer.OrdinalIgnoreCase);
        foreach (object item in (IEnumerable)rules)
        {
            try
            {
                dynamic rule = item;
                string? name = rule.Name;
                if (proposed is not null &&
                    (string.Equals(name, proposed.RuleName, StringComparison.OrdinalIgnoreCase) ||
                     ((int)rule.Action == Block && (int)rule.Direction == Outbound && (int)rule.Protocol == Tcp &&
                      string.Equals((string?)rule.ApplicationName, proposed.Path, StringComparison.OrdinalIgnoreCase) &&
                      proposed.Address.Equals(SingleHost((string?)rule.RemoteAddresses)) &&
                      (string?)rule.RemotePorts == "*" && (string?)rule.LocalPorts == "*" &&
                      (string?)rule.LocalAddresses == "*" && (int)rule.Profiles == AllProfiles &&
                      (bool)rule.Enabled)))
                    throw new InvalidOperationException("The firewall already has a rule for this application and address.");
                if (name?.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) != true) continue;
                matches[name] = matches.ContainsKey(name) ? null : ReadOwned(item);
            }
            finally { Release(item); }
        }
        return matches.Values.OfType<ConnectionBlock>().OrderBy(b => b.Path, StringComparer.OrdinalIgnoreCase)
            .ThenBy(b => b.Id, StringComparer.Ordinal).ToArray();
    }

    /// <summary>Call only after confirmation of the app, address and persistent machine-wide scope.</summary>
    internal static ConnectionBlock Create(ConnectionReview c)
    {
        RequireElevation();
        if (Restriction(c) is { } reason) throw new InvalidOperationException(reason);
        var target = new ConnectionBlock(c.Owner.Path, c.Remote.Address, ComputeId(c.Owner.Path, c.Remote.Address));
        using var gate = target.Lock();
        using var firewall = new Firewall();
        firewall.RequireActivePolicy();
        Scan(firewall.Rules, target);

        // Configure an unattached rule. No properties of existing rules or
        // firewall profiles are ever assigned.
        dynamic rule = NewComObject("HNetCfg.FWRule");
        try
        {
            rule.Name = target.RuleName;
            rule.Grouping = Group;
            rule.Description = Description;
            rule.ApplicationName = target.Path;
            rule.Direction = Outbound;
            rule.Action = Block;
            rule.Profiles = AllProfiles;
            rule.Protocol = Tcp;
            rule.LocalPorts = "*";
            rule.RemotePorts = "*";
            rule.LocalAddresses = "*";
            rule.RemoteAddresses = target.Address.ToString();
            rule.Enabled = true;
            if (ReadOwned((object)rule) != target)
                throw new InvalidOperationException("Windows did not accept the exact requested scope.");
            if (ConnectionReview.Resolve(c.ToArguments()) is not { } live || Restriction(live) is not null ||
                live.Owner.Path != target.Path || live.Owner.Name != c.Owner.Name ||
                !live.Remote.Address.Equals(target.Address))
                throw new InvalidOperationException("The selected connection or application changed. Refresh the list.");
            if (firewall.Exists(target.RuleName))
                throw new InvalidOperationException("The firewall rule name is already in use.");
            ((dynamic)firewall.Rules).Add(rule);
        }
        finally { Release((object)rule); }

        // Read back through a new COM policy object. Report uncertainty rather
        // than deleting a rule whose identity or scope cannot be confirmed.
        if (!Snapshot().Contains(target))
            throw new InvalidOperationException("The rule was submitted but could not be verified. Review Windows Defender Firewall.");
        return target;
    }

    internal void Remove()
    {
        RequireElevation();
        if (!IsId(Id) || !ExactPath(Path) || !IsUnicast(Address) || Id != ComputeId(Path, Address))
            throw new InvalidOperationException("Invalid firewall rule identity.");
        using var gate = Lock();
        using var firewall = new Firewall();
        if (!Scan(firewall.Rules).Contains(this) || !firewall.Exists(RuleName, this))
            throw new InvalidOperationException("The rule changed or is missing. Refresh the list.");
        ((dynamic)firewall.Rules).Remove(RuleName);
        if (firewall.Exists(RuleName))
            throw new InvalidOperationException("Windows could not confirm removal of this rule.");
    }

    private static void RequireElevation()
    {
        if (!Installer.IsElevated()) throw new Win32Exception(InstallerExitCodes.ElevationRequired);
    }

    // Keep simultaneous Whitehat helper invocations from racing a check/add
    // or check/remove sequence. No background service or durable lock file.
    private Mutex Lock()
    {
        var gate = new Mutex(false, @"Global\WhitehatSecurity-ConnectionBlock-" + Id, out var first);
        if (first) return gate;
        gate.Dispose();
        throw new InvalidOperationException("Another change to this rule is already in progress.");
    }

    private static object NewComObject(string progId) =>
        Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!)!;

    private static void Release(object item)
    {
        if (Marshal.IsComObject(item)) Marshal.ReleaseComObject(item);
    }

    private sealed class Firewall : IDisposable
    {
        private readonly dynamic _policy = NewComObject("HNetCfg.FwPolicy2");
        internal object Rules { get; }
        internal Firewall() => Rules = _policy.Rules;

        internal void RequireActivePolicy()
        {
            int active = _policy.CurrentProfileTypes;
            if ((int)_policy.LocalPolicyModifyState != 0 || (active & 7) == 0)
                throw new InvalidOperationException("Windows policy does not allow an effective local firewall rule.");
            foreach (int profile in new[] { 1, 2, 4 })
                if ((active & profile) != 0 && !(bool)_policy.FirewallEnabled[profile])
                    throw new InvalidOperationException("Windows Defender Firewall is disabled for an active network.");
        }

        internal bool Exists(string name, ConnectionBlock? expected = null)
        {
            object item;
            try { item = ((dynamic)Rules).Item(name); }
            catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { return false; }
            try { return expected is null || ReadOwned(item) == expected; }
            finally { Release(item); }
        }

        public void Dispose()
        {
            Release(Rules);
            Release((object)_policy);
        }
    }
}
