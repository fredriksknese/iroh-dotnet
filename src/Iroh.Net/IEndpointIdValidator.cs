using System.Net;
using Iroh.Base;

namespace Iroh.Net;

/// <summary>Which side of a connection an identity check is running on.</summary>
public enum ConnectionDirection
{
    /// <summary>We dialled the peer.</summary>
    Outbound,

    /// <summary>The peer dialled us.</summary>
    Inbound,
}

/// <summary>
/// An application hook consulted once the peer's identity is known but before the connection is
/// handed to any protocol handler.
/// </summary>
/// <remarks>
/// This covers two long-standing upstream requests: validating endpoint ids before establishing a
/// direct connection (n0-computer/iroh#3535) and blocking peers by address or other device-level
/// identifier (n0-computer/iroh#3456). Returning false closes the connection immediately.
/// </remarks>
public interface IEndpointIdValidator
{
    /// <summary>Decides whether a connection with this peer may proceed.</summary>
    ValueTask<bool> IsAllowedAsync(
        EndpointId endpointId,
        IPEndPoint remoteAddress,
        ConnectionDirection direction,
        CancellationToken cancellationToken);
}

/// <summary>
/// Allows only the endpoints on a list. A small but genuinely useful policy: private swarms where
/// membership is known ahead of time.
/// </summary>
public sealed class AllowListValidator : IEndpointIdValidator
{
    private readonly HashSet<EndpointId> _allowed;

    /// <summary>Creates a validator permitting exactly <paramref name="allowed"/>.</summary>
    public AllowListValidator(IEnumerable<EndpointId> allowed)
    {
        ArgumentNullException.ThrowIfNull(allowed);
        _allowed = [.. allowed];
    }

    /// <inheritdoc/>
    public ValueTask<bool> IsAllowedAsync(
        EndpointId endpointId,
        IPEndPoint remoteAddress,
        ConnectionDirection direction,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult(_allowed.Contains(endpointId));
}
