using System.Diagnostics.Metrics;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// Counters for a running relay.
/// </summary>
/// <remarks>
/// Published both as <see cref="Meter"/> instruments for a real metrics pipeline and as plain
/// properties, which is what makes them assertable in tests. Rate-limit counters exist because
/// operators need to know what fraction of connections actually hit the limit before turning it on
/// for a public relay (n0-computer/iroh#4453).
/// </remarks>
public sealed class RelayServerMetrics : IDisposable
{
    /// <summary>The meter name instruments are published under.</summary>
    public const string MeterName = "Iroh.Relay";

    private readonly Meter _meter;
    private long _clientsAccepted;
    private long _clientsRejected;
    private long _packetsForwarded;
    private long _packetsDropped;
    private long _packetsUndeliverable;
    private long _bytesForwarded;
    private long _clientsRateLimited;

    /// <summary>Creates a metrics sink.</summary>
    public RelayServerMetrics()
    {
        _meter = new Meter(MeterName);
        _meter.CreateObservableCounter("iroh.relay.clients.accepted", () => ClientsAccepted);
        _meter.CreateObservableCounter("iroh.relay.clients.rejected", () => ClientsRejected);
        _meter.CreateObservableCounter("iroh.relay.packets.forwarded", () => PacketsForwarded);
        _meter.CreateObservableCounter("iroh.relay.packets.dropped", () => PacketsDropped);
        _meter.CreateObservableCounter("iroh.relay.packets.undeliverable", () => PacketsUndeliverable);
        _meter.CreateObservableCounter("iroh.relay.bytes.forwarded", () => BytesForwarded);
        _meter.CreateObservableCounter("iroh.relay.clients.rate_limited", () => ClientsRateLimited);
    }

    /// <summary>Clients that completed authentication.</summary>
    public long ClientsAccepted => Interlocked.Read(ref _clientsAccepted);

    /// <summary>Connections refused, almost always a failed signature.</summary>
    public long ClientsRejected => Interlocked.Read(ref _clientsRejected);

    /// <summary>Packets handed to a destination client.</summary>
    public long PacketsForwarded => Interlocked.Read(ref _packetsForwarded);

    /// <summary>Packets dropped because the destination's queue was full.</summary>
    public long PacketsDropped => Interlocked.Read(ref _packetsDropped);

    /// <summary>Packets addressed to an endpoint that is not connected here.</summary>
    public long PacketsUndeliverable => Interlocked.Read(ref _packetsUndeliverable);

    /// <summary>Total bytes forwarded.</summary>
    public long BytesForwarded => Interlocked.Read(ref _bytesForwarded);

    /// <summary>Number of times a client was throttled.</summary>
    public long ClientsRateLimited => Interlocked.Read(ref _clientsRateLimited);

    internal void ClientAccepted() => Interlocked.Increment(ref _clientsAccepted);

    internal void ClientRejected() => Interlocked.Increment(ref _clientsRejected);

    internal void PacketForwarded(int bytes)
    {
        Interlocked.Increment(ref _packetsForwarded);
        Interlocked.Add(ref _bytesForwarded, bytes);
    }

    internal void PacketDropped() => Interlocked.Increment(ref _packetsDropped);

    internal void PacketUndeliverable() => Interlocked.Increment(ref _packetsUndeliverable);

    internal void ClientRateLimited() => Interlocked.Increment(ref _clientsRateLimited);

    /// <inheritdoc/>
    public void Dispose() => _meter.Dispose();
}
