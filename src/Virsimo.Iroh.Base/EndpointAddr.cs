using System.Collections.Immutable;
using System.Net;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Base;

/// <summary>
/// Everything needed to dial an endpoint: who it is, and optionally where to find it.
/// </summary>
/// <remarks>
/// <para>
/// The <see cref="EndpointId"/> is required; addresses are optional. With no addresses the dialer
/// falls back to its configured discovery services, which is slower but means an identity alone is
/// a valid address.
/// </para>
/// <para>
/// Addresses are held as a sorted, deduplicated set of <see cref="TransportAddr"/>, matching the
/// <c>BTreeSet</c> iroh keeps them in. That ordering is not cosmetic: it is the order they appear
/// in on the wire, so two implementations that sort differently produce different tickets for the
/// same endpoint.
/// </para>
/// </remarks>
public sealed class EndpointAddr : IEquatable<EndpointAddr>
{
    private readonly ImmutableArray<TransportAddr> _addresses;

    private EndpointAddr(EndpointId endpointId, IEnumerable<TransportAddr>? addresses)
    {
        EndpointId = endpointId;
        _addresses = Sort(addresses);
    }

    /// <summary>Creates an address in the shape most callers want: direct addresses and a relay.</summary>
    public EndpointAddr(
        EndpointId endpointId,
        IEnumerable<IPEndPoint>? directAddresses = null,
        RelayUrl? relayUrl = null)
        : this(endpointId, Combine(directAddresses, relayUrl))
    {
    }

    /// <summary>Creates an address from an identity and any number of transport addresses.</summary>
    public static EndpointAddr FromParts(EndpointId endpointId, IEnumerable<TransportAddr> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        return new EndpointAddr(endpointId, addresses);
    }

    /// <summary>The identity of the endpoint.</summary>
    public EndpointId EndpointId { get; }

    /// <summary>Every known way of reaching the endpoint, in wire order.</summary>
    public ImmutableArray<TransportAddr> Addresses => _addresses;

    /// <summary>Known socket addresses at which the endpoint may be reachable directly.</summary>
    public ImmutableArray<IPEndPoint> DirectAddresses =>
        [.. _addresses.OfType<TransportAddr.Ip>().Select(ip => ip.EndPoint)];

    /// <summary>The endpoint's home relay, if known.</summary>
    /// <remarks>
    /// iroh allows several, though in practice an endpoint advertises one; this returns the first
    /// in wire order.
    /// </remarks>
    public RelayUrl? RelayUrl =>
        _addresses.OfType<TransportAddr.Relay>().Select(relay => relay.Url).FirstOrDefault();

    /// <summary>Every relay the endpoint advertises.</summary>
    public ImmutableArray<RelayUrl> RelayUrls =>
        [.. _addresses.OfType<TransportAddr.Relay>().Select(relay => relay.Url)];

    /// <summary>Whether this address carries any dialing information beyond the identity.</summary>
    public bool HasAddressingInformation => _addresses.Length > 0;

    /// <summary>Returns a copy with additional transport addresses merged in.</summary>
    public EndpointAddr WithAddresses(IEnumerable<TransportAddr> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        return FromParts(EndpointId, _addresses.Concat(addresses));
    }

    /// <summary>Returns a copy with additional direct addresses merged in.</summary>
    public EndpointAddr WithDirectAddresses(IEnumerable<IPEndPoint> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        return WithAddresses(addresses.Select(TransportAddr.FromIp));
    }

    /// <summary>Returns a copy whose relays are replaced by <paramref name="relayUrl"/>.</summary>
    public EndpointAddr WithRelayUrl(RelayUrl? relayUrl)
    {
        var withoutRelays = _addresses.Where(address => address is not TransportAddr.Relay);
        return new EndpointAddr(
            EndpointId,
            relayUrl is null ? withoutRelays : withoutRelays.Append(TransportAddr.FromRelay(relayUrl)));
    }

    /// <summary>Writes the address in the postcard form iroh's <c>EndpointAddr</c> serializes to.</summary>
    public void Write(PostcardWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        writer.WriteEndpointId(EndpointId);
        writer.WriteLength(_addresses.Length);
        foreach (var address in _addresses)
        {
            address.Write(writer);
        }
    }

    /// <summary>Reads an address written by <see cref="Write"/>.</summary>
    public static EndpointAddr Read(ref PostcardReader reader)
    {
        var endpointId = reader.ReadEndpointId();
        var count = reader.ReadLength();

        var addresses = new List<TransportAddr>(Math.Min(count, 64));
        for (var i = 0; i < count; i++)
        {
            addresses.Add(TransportAddr.Read(ref reader));
        }

        return new EndpointAddr(endpointId, addresses);
    }

    /// <inheritdoc/>
    public bool Equals(EndpointAddr? other) =>
        other is not null &&
        EndpointId == other.EndpointId &&
        _addresses.SequenceEqual(other._addresses);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as EndpointAddr);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(EndpointId);
        foreach (var address in _addresses)
        {
            hash.Add(address);
        }

        return hash.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        var addressText = string.Join(", ", _addresses);
        return addressText.Length == 0
            ? EndpointId.ToString()
            : $"{EndpointId} [{addressText}]";
    }

    private static IEnumerable<TransportAddr> Combine(
        IEnumerable<IPEndPoint>? directAddresses,
        RelayUrl? relayUrl)
    {
        var addresses = directAddresses?.Select(TransportAddr.FromIp) ?? [];
        return relayUrl is null ? addresses : addresses.Append(TransportAddr.FromRelay(relayUrl));
    }

    private static ImmutableArray<TransportAddr> Sort(IEnumerable<TransportAddr>? addresses)
    {
        if (addresses is null)
        {
            return [];
        }

        var sorted = new SortedSet<TransportAddr>(addresses, Comparer<TransportAddr>.Default);
        return [.. sorted];
    }
}
