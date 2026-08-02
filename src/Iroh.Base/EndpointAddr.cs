using System.Collections.Immutable;
using System.Net;

namespace Iroh.Base;

/// <summary>
/// Everything needed to dial an endpoint: who it is, and optionally where to find it.
/// </summary>
/// <remarks>
/// The <see cref="EndpointId"/> is required; addresses are optional. With no addresses the dialer
/// falls back to its configured discovery services, which is slower but means an identity alone is
/// a valid address.
/// </remarks>
public sealed class EndpointAddr : IEquatable<EndpointAddr>
{
    /// <summary>Creates an address.</summary>
    public EndpointAddr(
        EndpointId endpointId,
        IEnumerable<IPEndPoint>? directAddresses = null,
        RelayUrl? relayUrl = null)
    {
        EndpointId = endpointId;
        RelayUrl = relayUrl;
        DirectAddresses = directAddresses is null
            ? []
            : [.. directAddresses.Distinct()];
    }

    /// <summary>The identity of the endpoint.</summary>
    public EndpointId EndpointId { get; }

    /// <summary>Known socket addresses at which the endpoint may be reachable directly.</summary>
    public ImmutableArray<IPEndPoint> DirectAddresses { get; }

    /// <summary>The endpoint's home relay, if known.</summary>
    public RelayUrl? RelayUrl { get; }

    /// <summary>Whether this address carries any dialing information beyond the identity.</summary>
    public bool HasAddressingInformation => DirectAddresses.Length > 0 || RelayUrl is not null;

    /// <summary>Returns a copy with additional direct addresses merged in.</summary>
    public EndpointAddr WithDirectAddresses(IEnumerable<IPEndPoint> addresses)
    {
        ArgumentNullException.ThrowIfNull(addresses);
        return new EndpointAddr(EndpointId, DirectAddresses.Concat(addresses), RelayUrl);
    }

    /// <summary>Returns a copy with the given relay.</summary>
    public EndpointAddr WithRelayUrl(RelayUrl? relayUrl) => new(EndpointId, DirectAddresses, relayUrl);

    /// <inheritdoc/>
    public bool Equals(EndpointAddr? other) =>
        other is not null &&
        EndpointId == other.EndpointId &&
        Equals(RelayUrl, other.RelayUrl) &&
        DirectAddresses.SequenceEqual(other.DirectAddresses);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as EndpointAddr);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(EndpointId);
        hash.Add(RelayUrl);
        foreach (var address in DirectAddresses)
        {
            hash.Add(address);
        }

        return hash.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        var parts = DirectAddresses.Select(a => a.ToString());
        if (RelayUrl is not null)
        {
            parts = parts.Append($"relay={RelayUrl}");
        }

        var addressText = string.Join(", ", parts);
        return addressText.Length == 0
            ? EndpointId.ToString()
            : $"{EndpointId} [{addressText}]";
    }
}
