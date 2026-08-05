using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Net;

/// <summary>Which side opened a connection.</summary>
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
/// This covers a long-standing upstream request: validating endpoint ids before a connection is
/// put to use (n0-computer/iroh#3535). Returning false closes the connection immediately.
/// </remarks>
public interface IEndpointIdValidator
{
    /// <summary>Decides whether a connection with this peer may proceed.</summary>
    ValueTask<bool> IsAllowedAsync(
        EndpointId endpointId,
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
        ConnectionDirection direction,
        CancellationToken cancellationToken) =>
        ValueTask.FromResult(_allowed.Contains(endpointId));
}
