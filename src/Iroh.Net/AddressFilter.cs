using System.Net;
using System.Net.Sockets;

namespace Iroh.Net;

/// <summary>
/// Decides which transport addresses this endpoint will advertise and probe.
/// </summary>
/// <remarks>
/// One filter, applied at every candidate source — locally enumerated interfaces, addresses
/// learned from discovery, and hole-punching candidates alike. Upstream applies its filter
/// unevenly, so NAT-traversal candidates escape it (n0-computer/iroh#4399) while an explicitly
/// configured external address gets silently dropped from published records (reported in
/// n0-computer/iroh#4424). Addresses in <see cref="AlwaysAllow"/> are never filtered: configuring
/// one is already an explicit decision.
/// </remarks>
public sealed class AddressFilter
{
    /// <summary>Keeps loopback addresses, which is what makes same-host peers work.</summary>
    public bool AllowLoopback { get; set; } = true;

    /// <summary>Keeps link-local addresses (n0-computer/iroh#3541).</summary>
    public bool AllowLinkLocal { get; set; } = true;

    /// <summary>Keeps RFC1918 and unique-local addresses, i.e. the LAN.</summary>
    public bool AllowPrivate { get; set; } = true;

    /// <summary>Keeps publicly routable addresses.</summary>
    public bool AllowGlobalUnicast { get; set; } = true;

    /// <summary>Addresses that bypass every rule above.</summary>
    public IList<IPEndPoint> AlwaysAllow { get; } = [];

    /// <summary>A filter that publishes nothing but explicitly configured addresses.</summary>
    public static AddressFilter RelayOnly() => new()
    {
        AllowLoopback = false,
        AllowLinkLocal = false,
        AllowPrivate = false,
        AllowGlobalUnicast = false,
    };

    /// <summary>Whether <paramref name="address"/> may be advertised or probed.</summary>
    public bool IsAllowed(IPEndPoint address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (AlwaysAllow.Contains(address))
        {
            return true;
        }

        var ip = address.Address;

        if (IPAddress.IsLoopback(ip))
        {
            return AllowLoopback;
        }

        if (ip.IsIPv6LinkLocal || (ip.AddressFamily == AddressFamily.InterNetwork && IsIPv4LinkLocal(ip)))
        {
            return AllowLinkLocal;
        }

        if (IsPrivate(ip))
        {
            return AllowPrivate;
        }

        return AllowGlobalUnicast;
    }

    /// <summary>Applies the filter, removing duplicates as it goes (n0-computer/iroh#4253).</summary>
    public IReadOnlyList<IPEndPoint> Apply(IEnumerable<IPEndPoint> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        return [.. addresses.Where(IsAllowed).Distinct()];
    }

    private static bool IsIPv4LinkLocal(IPAddress address)
    {
        Span<byte> bytes = stackalloc byte[4];
        return address.TryWriteBytes(bytes, out _) && bytes[0] == 169 && bytes[1] == 254;
    }

    private static bool IsPrivate(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            // fc00::/7, unique local addresses.
            Span<byte> v6 = stackalloc byte[16];
            return address.TryWriteBytes(v6, out _) && (v6[0] & 0xfe) == 0xfc;
        }

        Span<byte> bytes = stackalloc byte[4];
        if (!address.TryWriteBytes(bytes, out _))
        {
            return false;
        }

        return bytes[0] switch
        {
            10 => true,
            172 => bytes[1] >= 16 && bytes[1] <= 31,
            192 => bytes[1] == 168,
            100 => bytes[1] >= 64 && bytes[1] <= 127,   // CGNAT, RFC 6598
            _ => false,
        };
    }
}
