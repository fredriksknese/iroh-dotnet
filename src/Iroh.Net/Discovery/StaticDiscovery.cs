using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Iroh.Base;

namespace Iroh.Net.Discovery;

/// <summary>
/// An in-memory address book. Useful for tests, for bootstrap peers, and for applications that
/// distribute tickets out of band and never want a network lookup.
/// </summary>
public sealed class StaticDiscovery : IDiscovery
{
    private readonly ConcurrentDictionary<EndpointId, EndpointAddr> _addresses = new();

    /// <inheritdoc/>
    public string Name => "static";

    /// <summary>Adds or replaces the address known for an endpoint.</summary>
    public StaticDiscovery Add(EndpointAddr address)
    {
        ArgumentNullException.ThrowIfNull(address);
        _addresses[address.EndpointId] = address;
        return this;
    }

    /// <summary>Adds the address carried by a ticket.</summary>
    public StaticDiscovery Add(EndpointTicket ticket)
    {
        ArgumentNullException.ThrowIfNull(ticket);
        return Add(ticket.Address);
    }

    /// <summary>Removes an endpoint from the address book.</summary>
    public bool Remove(EndpointId endpointId) => _addresses.TryRemove(endpointId, out _);

    /// <inheritdoc/>
    public async IAsyncEnumerable<EndpointAddr> ResolveAsync(
        EndpointId endpointId,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (_addresses.TryGetValue(endpointId, out var address))
        {
            yield return address;
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public ValueTask PublishAsync(EndpointAddr address, CancellationToken cancellationToken) =>
        ValueTask.CompletedTask;
}
