using Iroh.Base;

namespace Iroh.Net.Discovery;

/// <summary>
/// Resolves an <see cref="EndpointId"/> to somewhere you can actually dial, and optionally
/// publishes this endpoint's own address so others can do the same.
/// </summary>
/// <remarks>
/// Providers are consulted only when they are configured. iroh has a bug where a statically
/// configured provider still triggers internet lookups (n0-computer/iroh#3741); here the endpoint
/// asks exactly the providers it was given, in order, and stops at the first useful answer.
/// </remarks>
public interface IDiscovery
{
    /// <summary>A stable name used in logs and errors.</summary>
    string Name { get; }

    /// <summary>
    /// Looks up addresses for <paramref name="endpointId"/>. Yields nothing when the provider has
    /// no opinion; it must not block indefinitely and must honour the cancellation token.
    /// </summary>
    IAsyncEnumerable<EndpointAddr> ResolveAsync(EndpointId endpointId, CancellationToken cancellationToken);

    /// <summary>
    /// Publishes this endpoint's own address, if the provider supports publishing.
    /// </summary>
    /// <remarks>
    /// Implementations must not publish an address that carries no dialing information —
    /// n0-computer/iroh#3810 is exactly that bug, where empty records get published and then
    /// resolve to nothing.
    /// </remarks>
    ValueTask PublishAsync(EndpointAddr address, CancellationToken cancellationToken);
}
