using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Iroh.Base;
using Iroh.Relay;
using Microsoft.Extensions.Logging;

namespace Iroh.Net;

/// <summary>
/// Carries QUIC packets to a peer over whichever path is available — today a relay, and in a later
/// phase a hole-punched direct path — without QUIC ever noticing which.
/// </summary>
/// <remarks>
/// <para>
/// iroh solves this by owning the UDP socket underneath QUIC. .NET cannot: MsQuic binds its own
/// socket and offers no way to substitute a transport. So the shim sits <em>beside</em> QUIC
/// instead of underneath it.
/// </para>
/// <para>
/// For each remote peer a small UDP socket is bound on loopback. Dialling that peer means pointing
/// QUIC at <c>127.0.0.1:&lt;pipe port&gt;</c>; every datagram QUIC sends there is picked up and
/// forwarded over the relay, and every packet the relay delivers is injected back the same way.
/// Because QUIC only ever talks to a stable loopback address, switching the real path underneath
/// costs nothing and needs no connection migration.
/// </para>
/// <para>
/// The costs, all documented in <c>docs/architecture.md</c>: one extra loopback hop, no GSO or GRO,
/// and one socket plus one receive loop per peer.
/// </para>
/// </remarks>
internal sealed class MagicSocket : IAsyncDisposable
{
    private readonly RelayClient _relay;
    private readonly IPEndPoint? _injectTarget;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<EndpointId, PeerPipe> _pipes = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly Task _pump;
    private int _disposed;

    public MagicSocket(RelayClient relay, IPEndPoint? injectTarget, ILogger logger)
    {
        _relay = relay;
        _injectTarget = injectTarget;
        _logger = logger;
        _pump = Task.Run(() => PumpAsync(_shutdown.Token));
    }

    /// <summary>The relay this socket currently sends through.</summary>
    public RelayClient Relay => _relay;

    /// <summary>How many peers have a pipe open.</summary>
    public int PipeCount => _pipes.Count;

    /// <summary>
    /// Returns the loopback address QUIC should dial in order to reach <paramref name="peer"/>
    /// through the relay.
    /// </summary>
    public IPEndPoint GetDialAddress(EndpointId peer) => GetOrCreatePipe(peer, forInbound: false).QuicFacingAddress;

    private PeerPipe GetOrCreatePipe(EndpointId peer, bool forInbound)
    {
        return _pipes.GetOrAdd(
            peer,
            static (key, state) => new PeerPipe(
                key,
                state.Family,
                state.ForInbound ? state.InjectTarget : null,
                state.Socket.ForwardToRelay,
                state.Socket._logger),
            (Family: PipeFamily, InjectTarget: _injectTarget, ForInbound: forInbound, Socket: this));
    }

    private AddressFamily PipeFamily =>
        _injectTarget?.AddressFamily ?? AddressFamily.InterNetwork;

    private void ForwardToRelay(EndpointId peer, ReadOnlySpan<byte> payload)
    {
        if (!_relay.Send(peer, payload))
        {
            // Dropping is acceptable here: this is a datagram path and QUIC retransmits. It is
            // still worth seeing in logs, because a steady stream of these means the relay queue
            // is the bottleneck.
            _logger.LogTrace("Dropped a {Bytes} byte packet for {Peer}: the relay queue is full.", payload.Length, peer);
        }
    }

    private async Task PumpAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var packet in _relay.Packets.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                if (_injectTarget is null)
                {
                    // Nothing is listening locally, so an unsolicited relayed packet has nowhere
                    // to go unless we already dialled this peer.
                    if (!_pipes.TryGetValue(packet.Source, out var existing))
                    {
                        continue;
                    }

                    existing.Deliver(packet.Payload.Span);
                    continue;
                }

                var pipe = GetOrCreatePipe(packet.Source, forInbound: true);
                pipe.Deliver(packet.Payload.Span);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "The relay pump stopped.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        try
        {
            await _pump.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "The relay pump ended with an error.");
        }

        foreach (var pipe in _pipes.Values)
        {
            pipe.Dispose();
        }

        _pipes.Clear();
        _shutdown.Dispose();
    }

    /// <summary>One peer's loopback shim.</summary>
    private sealed class PeerPipe : IDisposable
    {
        private readonly Socket _socket;
        private readonly EndpointId _peer;
        private readonly Action<EndpointId, ReadOnlySpan<byte>> _forward;
        private readonly ILogger _logger;
        private readonly CancellationTokenSource _shutdown = new();
        private IPEndPoint? _quicTarget;
        private int _disposed;

        public PeerPipe(
            EndpointId peer,
            AddressFamily family,
            IPEndPoint? quicTarget,
            Action<EndpointId, ReadOnlySpan<byte>> forward,
            ILogger logger)
        {
            _peer = peer;
            _forward = forward;
            _logger = logger;
            _quicTarget = quicTarget;

            var loopback = family == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            _socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
            _socket.Bind(new IPEndPoint(loopback, 0));
            QuicFacingAddress = (IPEndPoint)_socket.LocalEndPoint!;

            _ = Task.Run(() => ReceiveLoopAsync(_shutdown.Token));
        }

        /// <summary>The address the local QUIC stack talks to for this peer.</summary>
        public IPEndPoint QuicFacingAddress { get; }

        /// <summary>Hands a packet from the network to the local QUIC stack.</summary>
        public void Deliver(ReadOnlySpan<byte> payload)
        {
            var target = _quicTarget;
            if (target is null || Volatile.Read(ref _disposed) != 0)
            {
                // We have not seen the local QUIC stack yet, so there is nowhere to put this.
                return;
            }

            try
            {
                _socket.SendTo(payload, SocketFlags.None, target);
            }
            catch (SocketException ex)
            {
                _logger.LogTrace(ex, "Could not inject a packet for {Peer}.", _peer);
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
        {
            var buffer = new byte[64 * 1024];
            var from = new IPEndPoint(
                _socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
                0);

            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, from, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (SocketException ex)
                {
                    _logger.LogTrace(ex, "The pipe for {Peer} failed to receive.", _peer);
                    continue;
                }

                // The first packet tells us where the local QUIC stack lives, which is how an
                // outbound dial learns its reply address.
                _quicTarget ??= (IPEndPoint)result.RemoteEndPoint;

                _forward(_peer, buffer.AsSpan(0, result.ReceivedBytes));
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            _shutdown.Cancel();
            _socket.Dispose();
            _shutdown.Dispose();
        }
    }
}
