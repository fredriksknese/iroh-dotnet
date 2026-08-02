using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Iroh.Base;
using Iroh.Net.Disco;
using Iroh.Relay;
using Microsoft.Extensions.Logging;

namespace Iroh.Net;

/// <summary>
/// Carries QUIC packets to a peer over whichever path currently works — a relay to begin with, a
/// hole-punched direct path once one is proven — without QUIC ever noticing the difference.
/// </summary>
/// <remarks>
/// <para>
/// iroh does this by owning the UDP socket underneath QUIC. .NET cannot: MsQuic binds its own
/// socket and offers no way to substitute a transport. So the shim sits <em>beside</em> QUIC.
/// </para>
/// <para>
/// Each peer gets a small UDP socket bound on loopback. Dialling that peer means pointing QUIC at
/// <c>127.0.0.1:&lt;pipe port&gt;</c>; datagrams QUIC sends there go out over the current best
/// path, and packets arriving from the peer are injected back the same way. Because QUIC only ever
/// talks to a stable loopback address, upgrading a live connection from relay to direct costs
/// nothing and needs no connection migration — which is the one place this design is genuinely
/// simpler than iroh's.
/// </para>
/// <para>
/// Hole-punching runs on a separate outer socket shared by all peers. Disco packets there are
/// distinguished from QUIC traffic by a magic prefix and are signed by the sending endpoint.
/// </para>
/// </remarks>
internal sealed class MagicSocket : IAsyncDisposable
{
    private readonly SecretKey _secretKey;
    private readonly RelayClient _relay;
    private readonly IPEndPoint? _injectTarget;
    private readonly MagicSocketOptions _options;
    private readonly ILogger _logger;

    private readonly Socket? _outer;
    private readonly ConcurrentDictionary<EndpointId, PeerPipe> _pipes = new();
    private readonly ConcurrentDictionary<EndpointId, PeerPath> _paths = new();
    private readonly ConcurrentDictionary<IPEndPoint, EndpointId> _addressOwners = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly List<Task> _loops = [];
    private int _disposed;

    public MagicSocket(
        SecretKey secretKey,
        RelayClient relay,
        IPEndPoint? injectTarget,
        MagicSocketOptions options,
        ILogger logger)
    {
        _secretKey = secretKey;
        _relay = relay;
        _injectTarget = injectTarget;
        _options = options;
        _logger = logger;

        _outer = options.EnableHolePunching ? BindOuterSocket(logger) : null;

        _loops.Add(Task.Run(() => PumpRelayAsync(_shutdown.Token)));

        if (_outer is not null)
        {
            _loops.Add(Task.Run(() => PumpOuterAsync(_shutdown.Token)));
            _loops.Add(Task.Run(() => MaintainPathsAsync(_shutdown.Token)));
        }
    }

    /// <summary>The local addresses this endpoint offers for hole-punching.</summary>
    public IReadOnlyList<IPEndPoint> LocalCandidates => _outer is null ? [] : EnumerateCandidates();

    /// <summary>The direct address currently in use for a peer, or null while it is on the relay.</summary>
    public IPEndPoint? GetDirectAddress(EndpointId peer) =>
        _paths.TryGetValue(peer, out var path) ? path.DirectAddress : null;

    /// <summary>Returns the loopback address QUIC should dial in order to reach a peer.</summary>
    public IPEndPoint GetDialAddress(EndpointId peer) => GetOrCreatePipe(peer, inbound: false).QuicFacingAddress;

    /// <summary>
    /// Starts trying to replace a relayed path to <paramref name="peer"/> with a direct one, by
    /// telling it where we can be reached.
    /// </summary>
    public void StartHolePunching(EndpointId peer)
    {
        if (_outer is null)
        {
            return;
        }

        _paths.GetOrAdd(peer, static _ => new PeerPath());

        var candidates = EnumerateCandidates();
        if (candidates.Count == 0)
        {
            return;
        }

        SendOverRelay(peer, DiscoMessage.CallMeMaybe(_secretKey.PublicKey, candidates));
    }

    private PeerPipe GetOrCreatePipe(EndpointId peer, bool inbound) =>
        _pipes.GetOrAdd(
            peer,
            static (key, state) => new PeerPipe(
                key,
                state.Family,
                state.Inbound ? state.InjectTarget : null,
                state.Socket.SendToPeer,
                state.Socket._logger),
            (Family: PipeFamily, InjectTarget: _injectTarget, Inbound: inbound, Socket: this));

    private AddressFamily PipeFamily => _injectTarget?.AddressFamily ?? AddressFamily.InterNetwork;

    /// <summary>Sends one QUIC datagram to a peer over its best current path.</summary>
    private void SendToPeer(EndpointId peer, ReadOnlySpan<byte> payload)
    {
        if (_paths.TryGetValue(peer, out var path) && path.DirectAddress is { } direct && _outer is not null)
        {
            try
            {
                _outer.SendTo(payload, SocketFlags.None, direct);
                return;
            }
            catch (SocketException ex)
            {
                // A direct path that has started failing goes back to the relay immediately rather
                // than after an idle timeout — the slow-detection problem behind
                // n0-computer/iroh#4424.
                _logger.LogDebug(ex, "Direct path to {Peer} at {Address} failed; falling back to the relay.", peer, direct);
                path.Demote();
            }
            catch (ObjectDisposedException)
            {
                return;
            }
        }

        if (!_relay.Send(peer, payload))
        {
            _logger.LogTrace("Dropped a {Bytes} byte packet for {Peer}: the relay queue is full.", payload.Length, peer);
        }
    }

    private async Task PumpRelayAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var packet in _relay.Packets.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                if (DiscoMessage.TryDecode(packet.Payload.Span, out var disco))
                {
                    HandleDisco(disco, from: null);
                    continue;
                }

                if (_injectTarget is null)
                {
                    if (_pipes.TryGetValue(packet.Source, out var existing))
                    {
                        existing.Deliver(packet.Payload.Span);
                    }

                    continue;
                }

                var known = _pipes.ContainsKey(packet.Source);
                GetOrCreatePipe(packet.Source, inbound: true).Deliver(packet.Payload.Span);

                if (!known)
                {
                    // A peer we have not seen before just arrived over the relay. Immediately
                    // start trying to get off it.
                    StartHolePunching(packet.Source);
                }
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

    private async Task PumpOuterAsync(CancellationToken cancellationToken)
    {
        var socket = _outer!;
        var buffer = new byte[64 * 1024];
        var any = new IPEndPoint(
            socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
            0);

        while (!cancellationToken.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, cancellationToken)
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
                // On Windows an ICMP port-unreachable surfaces as a receive error; it says nothing
                // about the socket's health, so keep going.
                _logger.LogTrace(ex, "The hole-punching socket failed to receive.");
                continue;
            }

            var from = (IPEndPoint)result.RemoteEndPoint;
            var datagram = buffer.AsSpan(0, result.ReceivedBytes);

            if (DiscoMessage.TryDecode(datagram, out var disco))
            {
                HandleDisco(disco, from);
                continue;
            }

            // Plain QUIC traffic on a direct path: route it to the pipe of whoever owns that
            // address, which disco established before any QUIC packet could arrive.
            if (_addressOwners.TryGetValue(from, out var owner) && _pipes.TryGetValue(owner, out var pipe))
            {
                pipe.Deliver(datagram);
            }
        }
    }

    private void HandleDisco(DiscoMessage message, IPEndPoint? from)
    {
        if (message.Sender == _secretKey.PublicKey)
        {
            return;
        }

        var path = _paths.GetOrAdd(message.Sender, static _ => new PeerPath());

        switch (message.Type)
        {
            case DiscoMessageType.CallMeMaybe:
                path.SetCandidates(_options.AddressFilter.Apply(message.Candidates));
                _ = ProbeAsync(message.Sender, path, _shutdown.Token);
                break;

            case DiscoMessageType.Ping when from is not null:
                // Answering a ping also teaches us that this peer lives at this address, which is
                // what lets inbound QUIC traffic from it be routed later.
                _addressOwners[from] = message.Sender;
                SendDisco(from, DiscoMessage.Pong(_secretKey.PublicKey, message.TransactionId, from));
                break;

            case DiscoMessageType.Pong when from is not null:
                if (path.CompletePing(message.TransactionId, _options.TimeProvider.GetUtcNow()))
                {
                    _addressOwners[from] = message.Sender;

                    if (path.Promote(from))
                    {
                        _logger.LogDebug(
                            "Upgraded the path to {Peer} from relay to direct at {Address}.",
                            message.Sender,
                            from);
                    }
                }

                break;

            default:
                break;
        }
    }

    private async Task ProbeAsync(EndpointId peer, PeerPath path, CancellationToken cancellationToken)
    {
        try
        {
            foreach (var candidate in path.Candidates)
            {
                if (cancellationToken.IsCancellationRequested || _outer is null)
                {
                    return;
                }

                if (!IsReachableFamily(candidate))
                {
                    // Pairing a v4 source with a v6 destination produces a path that cannot exist;
                    // upstream forms those pairs anyway (n0-computer/iroh#4292).
                    continue;
                }

                var transactionId = path.BeginPing(candidate, _options.TimeProvider.GetUtcNow());
                SendDisco(candidate, DiscoMessage.Ping(_secretKey.PublicKey, transactionId));

                // Staggered rather than fired as a burst (n0-computer/iroh#4386): a burst looks
                // like a flood to some middleboxes and tells us nothing extra.
                await Task.Delay(_options.ProbeStagger, _options.TimeProvider, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Probing {Peer} failed.", peer);
        }
    }

    private async Task MaintainPathsAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(_options.PathCheckInterval, _options.TimeProvider, cancellationToken)
                    .ConfigureAwait(false);

                var now = _options.TimeProvider.GetUtcNow();

                foreach (var (peer, path) in _paths)
                {
                    if (path.DirectAddress is not { } direct)
                    {
                        continue;
                    }

                    if (now - path.LastPongAt > _options.DeadPathTimeout)
                    {
                        // Actively noticing a dead path, instead of waiting for an idle timeout,
                        // is what keeps a CGNAT rebind from stalling a connection for a minute
                        // (n0-computer/iroh#4424).
                        _logger.LogDebug(
                            "No response from {Peer} at {Address} for {Timeout}; back to the relay.",
                            peer,
                            direct,
                            _options.DeadPathTimeout);

                        path.Demote();
                        StartHolePunching(peer);
                        continue;
                    }

                    var transactionId = path.BeginPing(direct, now);
                    SendDisco(direct, DiscoMessage.Ping(_secretKey.PublicKey, transactionId));
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private bool IsReachableFamily(IPEndPoint candidate) =>
        _outer is not null &&
        (_outer.AddressFamily == candidate.AddressFamily ||
         (_outer.AddressFamily == AddressFamily.InterNetworkV6 && _outer.DualMode));

    private void SendDisco(IPEndPoint destination, DiscoMessage message)
    {
        if (_outer is null)
        {
            return;
        }

        var target = destination;
        if (_outer.AddressFamily == AddressFamily.InterNetworkV6 &&
            destination.AddressFamily == AddressFamily.InterNetwork)
        {
            target = new IPEndPoint(destination.Address.MapToIPv6(), destination.Port);
        }

        try
        {
            _outer.SendTo(message.Encode(_secretKey), SocketFlags.None, target);
        }
        catch (SocketException ex)
        {
            _logger.LogTrace(ex, "Could not send a disco message to {Destination}.", destination);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private void SendOverRelay(EndpointId peer, DiscoMessage message) =>
        _relay.Send(peer, message.Encode(_secretKey));

    private IReadOnlyList<IPEndPoint> EnumerateCandidates()
    {
        if (_outer?.LocalEndPoint is not IPEndPoint bound)
        {
            return [];
        }

        var candidates = new List<IPEndPoint>();

        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
            {
                continue;
            }

            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.IsIPv6Multicast)
                {
                    continue;
                }

                candidates.Add(new IPEndPoint(unicast.Address, bound.Port));
            }
        }

        if (_relay.ObservedAddress is { } observed)
        {
            // What the relay sees is our address after NAT, and it is the candidate most likely
            // to work for a peer on the far side of one.
            candidates.Add(observed);
        }

        return _options.AddressFilter.Apply(candidates);
    }

    private static Socket? BindOuterSocket(ILogger logger)
    {
        try
        {
            var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp)
            {
                DualMode = true,
            };

            socket.Bind(new IPEndPoint(IPAddress.IPv6Any, 0));
            DisableUdpConnectionReset(socket);
            return socket;
        }
        catch (SocketException ex)
        {
            logger.LogDebug(ex, "Could not bind an IPv6 hole-punching socket; trying IPv4.");
        }

        try
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.Any, 0));
            DisableUdpConnectionReset(socket);
            return socket;
        }
        catch (SocketException ex)
        {
            logger.LogWarning(ex, "Could not bind a hole-punching socket; this endpoint will stay on the relay.");
            return null;
        }
    }

    private static void DisableUdpConnectionReset(Socket socket)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // Without this, one ICMP port-unreachable from a probe that hit nothing makes every
        // subsequent receive on the socket fail with ConnectionReset.
        const int SioUdpConnreset = -1744830452;
        socket.IOControl(SioUdpConnreset, [0, 0, 0, 0], null);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);
        _outer?.Dispose();

        foreach (var loop in _loops)
        {
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "A magic socket loop ended with an error.");
            }
        }

        foreach (var pipe in _pipes.Values)
        {
            pipe.Dispose();
        }

        _pipes.Clear();
        _paths.Clear();
        _addressOwners.Clear();
        _shutdown.Dispose();
    }

    /// <summary>What we know about how to reach one peer.</summary>
    private sealed class PeerPath
    {
        private readonly Lock _gate = new();
        private readonly Dictionary<ulong, IPEndPoint> _pendingPings = [];
        private IReadOnlyList<IPEndPoint> _candidates = [];
        private ulong _nextTransactionId = 1;

        public IPEndPoint? DirectAddress { get; private set; }

        public DateTimeOffset LastPongAt { get; private set; }

        public IReadOnlyList<IPEndPoint> Candidates
        {
            get
            {
                lock (_gate)
                {
                    return _candidates;
                }
            }
        }

        public void SetCandidates(IReadOnlyList<IPEndPoint> candidates)
        {
            lock (_gate)
            {
                _candidates = candidates;
            }
        }

        public ulong BeginPing(IPEndPoint destination, DateTimeOffset now)
        {
            lock (_gate)
            {
                var transactionId = _nextTransactionId++;
                _pendingPings[transactionId] = destination;

                // Bounded on purpose: a peer that never answers must not grow this without limit
                // (the shape of n0-computer/iroh#4390).
                if (_pendingPings.Count > 64)
                {
                    foreach (var stale in _pendingPings.Keys.Take(32).ToArray())
                    {
                        _pendingPings.Remove(stale);
                    }
                }

                return transactionId;
            }
        }

        public bool CompletePing(ulong transactionId, DateTimeOffset now)
        {
            lock (_gate)
            {
                if (!_pendingPings.Remove(transactionId))
                {
                    return false;
                }

                LastPongAt = now;
                return true;
            }
        }

        /// <summary>Adopts a direct address; returns true when this is a change.</summary>
        public bool Promote(IPEndPoint address)
        {
            lock (_gate)
            {
                if (Equals(DirectAddress, address))
                {
                    return false;
                }

                DirectAddress = address;
                return true;
            }
        }

        public void Demote()
        {
            lock (_gate)
            {
                DirectAddress = null;
                _pendingPings.Clear();
            }
        }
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

/// <summary>Tuning for <see cref="MagicSocket"/>.</summary>
internal sealed class MagicSocketOptions
{
    public bool EnableHolePunching { get; init; } = true;

    public AddressFilter AddressFilter { get; init; } = new();

    public TimeSpan ProbeStagger { get; init; } = TimeSpan.FromMilliseconds(25);

    public TimeSpan PathCheckInterval { get; init; } = TimeSpan.FromSeconds(2);

    public TimeSpan DeadPathTimeout { get; init; } = TimeSpan.FromSeconds(6);

    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
