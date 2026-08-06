using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// Forwards packets between endpoints that cannot reach each other directly, speaking iroh's relay
/// protocol.
/// </summary>
/// <remarks>
/// <para>
/// A relay sees only ciphertext: the QUIC connection it carries is end-to-end encrypted between the
/// two endpoints, so the relay learns who is talking to whom but never what is said. It is a
/// fallback, not a transport — once the endpoints hole-punch a direct path the relay stops seeing
/// traffic.
/// </para>
/// <para>
/// The wire protocol is iroh's, so a Rust iroh endpoint can use this server: <c>/relay</c> for
/// relaying and <c>/ping</c> for latency probes, the sub-protocol negotiated through
/// <c>Sec-WebSocket-Protocol</c>, and frames as
/// <see href="https://docs.rs/iroh-relay/1.0.3/">iroh-relay 1.0.3</see> defines them.
/// </para>
/// </remarks>
public sealed class RelayServer : IAsyncDisposable
{
    private readonly RelayServerOptions _options;
    private readonly ILogger<RelayServer> _logger;
    private readonly ConcurrentDictionary<EndpointId, EndpointState> _clients = new();
    private readonly ConcurrentDictionary<EndpointId, ConcurrentDictionary<EndpointId, byte>> _sentTo = new();
    private readonly Lock _registry = new();
    private readonly CancellationTokenSource _shutdown = new();
    private int _disposed;

    /// <summary>Creates a relay server.</summary>
    public RelayServer(RelayServerOptions? options = null, ILoggerFactory? loggerFactory = null)
    {
        _options = options ?? new RelayServerOptions();
        _logger = (loggerFactory ?? NullLoggerFactory.Instance).CreateLogger<RelayServer>();
    }

    /// <summary>Counters for this relay.</summary>
    public RelayServerMetrics Metrics { get; } = new();

    /// <summary>How many endpoints are currently connected.</summary>
    public int ConnectedClients => _clients.Count;

    /// <summary>Whether a given endpoint is connected to this relay right now.</summary>
    public bool IsConnected(EndpointId endpointId) => _clients.ContainsKey(endpointId);

    /// <summary>
    /// Handles an inbound relaying request. Map this onto <see cref="RelayProtocol.RelayPath"/>.
    /// </summary>
    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("This endpoint speaks the iroh relay protocol over websockets.")
                .ConfigureAwait(false);
            return;
        }

        var version = RelayProtocol.Negotiate(context.WebSockets.WebSocketRequestedProtocols);
        if (version is null)
        {
            // Answering with what we do support is the convention, and it is what lets a client
            // tell "wrong relay" apart from "relay too old".
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response
                .WriteAsync(
                    $"Unsupported relay protocol version: this relay supports {RelayProtocol.SupportedVersionsHeader}.")
                .ConfigureAwait(false);
            return;
        }

        // The x-iroh-relay-client-auth-v1 header, which would let a client authenticate with a
        // signature over exported TLS keying material and save a round trip, is deliberately
        // ignored: iroh treats a relay that cannot verify it as the normal case and falls back to
        // the challenge below.
        using var socket = await context.WebSockets
            .AcceptWebSocketAsync(RelayProtocol.ToVersionString(version.Value))
            .ConfigureAwait(false);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, _shutdown.Token);

        await ServeAsync(socket, version.Value, linked.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Answers a latency probe. Map this onto <see cref="RelayProtocol.ProbePath"/>.
    /// </summary>
    /// <remarks>
    /// The body is empty on purpose: what is being measured is the round trip, so anything in it
    /// would only add noise. The permissive CORS header is what lets a browser client probe too.
    /// </remarks>
    public static Task HandleProbeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        context.Response.StatusCode = StatusCodes.Status200OK;
        context.Response.Headers.AccessControlAllowOrigin = "*";
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        lock (_registry)
        {
            foreach (var state in _clients.Values)
            {
                foreach (var session in state.All())
                {
                    session.Close();
                }
            }

            _clients.Clear();
            _sentTo.Clear();
        }

        _shutdown.Dispose();
        Metrics.Dispose();
    }

    private async Task ServeAsync(WebSocket socket, RelayProtocolVersion version, CancellationToken cancellationToken)
    {
        EndpointId endpointId;
        try
        {
            endpointId = await AuthenticateAsync(socket, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IrohException or OperationCanceledException or WebSocketException)
        {
            Metrics.ClientRejected();
            _logger.LogDebug(ex, "A client failed the relay handshake.");
            await TryCloseAsync(socket, WebSocketCloseStatus.PolicyViolation, "authentication failed")
                .ConfigureAwait(false);
            return;
        }

        var session = new ClientSession(endpointId, socket, version, _options);

        Register(session);
        Metrics.ClientAccepted();
        _logger.LogDebug("Endpoint {Endpoint} connected, speaking {Version}.", endpointId, version);

        // The loops share a token of their own so that whichever of them ends first takes the
        // others with it. Without that the connection would linger until the ping loop's next
        // wake-up, which is a quarter of a minute after a client has already gone.
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var sending = SendLoopAsync(session, connection.Token);
        var pinging = PingLoopAsync(session, connection);

        try
        {
            await ReceiveLoopAsync(session, connection.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or IrohException)
        {
            _logger.LogDebug(ex, "The connection from {Endpoint} ended.", endpointId);
        }
        finally
        {
            // Completing the queue before cancelling lets whatever is already queued go out.
            session.Close();
            await sending.ConfigureAwait(false);
            await connection.CancelAsync().ConfigureAwait(false);
            await pinging.ConfigureAwait(false);

            Unregister(session);
            await TryCloseAsync(socket, WebSocketCloseStatus.NormalClosure, "closing").ConfigureAwait(false);
            _logger.LogDebug("Endpoint {Endpoint} disconnected.", endpointId);
        }
    }

    private async Task<EndpointId> AuthenticateAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        using var handshake = new TimeoutScope(_options.HandshakeTimeout, _options.TimeProvider, cancellationToken);

        var challenge = RandomNumberGenerator.GetBytes(RelayProtocol.ChallengeSize);
        await WebSocketFraming.SendAsync(socket, RelayHandshake.EncodeServerChallenge(challenge), handshake.Token)
            .ConfigureAwait(false);

        var raw = await WebSocketFraming.ReceiveAsync(socket, handshake.Token).ConfigureAwait(false)
                  ?? throw new IrohProtocolException("The client closed the connection during the handshake.");

        var frame = RelayHandshake.Decode(raw);
        if (frame.Type != RelayFrameType.ClientAuth)
        {
            throw new IrohProtocolException($"Expected a ClientAuth frame, got {frame.Type}.");
        }

        if (!RelayHandshake.VerifyChallenge(frame.EndpointId, challenge, frame.Payload.Span))
        {
            // The reason is the one iroh's relay sends, because a client surfaces it verbatim.
            await WebSocketFraming
                .SendAsync(socket, RelayHandshake.EncodeServerDeniesAuth("signature invalid"), handshake.Token)
                .ConfigureAwait(false);

            throw new IrohAuthenticationException($"{frame.EndpointId} did not sign the challenge correctly.");
        }

        await WebSocketFraming.SendAsync(socket, RelayHandshake.EncodeServerConfirmsAuth(), handshake.Token)
            .ConfigureAwait(false);

        return frame.EndpointId;
    }

    private async Task ReceiveLoopAsync(ClientSession session, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var raw = await WebSocketFraming.ReceiveAsync(session.Socket, cancellationToken).ConfigureAwait(false);
            if (raw is null)
            {
                return;
            }

            session.MarkActive(_options.TimeProvider.GetUtcNow());
            var frame = RelayFrame.DecodeFromClient(raw);

            switch (frame.Type)
            {
                case RelayFrameType.ClientToRelayDatagram:
                case RelayFrameType.ClientToRelayDatagramBatch:
                    await ThrottleAsync(session, raw.Length, cancellationToken).ConfigureAwait(false);
                    Forward(session, frame.EndpointId, frame.Datagrams);
                    break;

                case RelayFrameType.Ping:
                    session.TryEnqueue(RelayFrame.EncodePing(RelayFrameType.Pong, frame.PingPayload.Span));
                    break;

                case RelayFrameType.Pong:
                    session.PongReceived(frame.PingPayload.Span);
                    break;

                default:
                    throw new IrohProtocolException($"A client may not send a {frame.Type} frame.");
            }
        }
    }

    private void Forward(ClientSession from, EndpointId destination, RelayDatagrams datagrams)
    {
        if (!_clients.TryGetValue(destination, out var state))
        {
            // Dropped rather than answered: iroh only sends EndpointGone for an endpoint that was
            // reachable and then left, so inventing one here would tell a client to forget a path
            // it never had.
            Metrics.PacketUndeliverable();
            return;
        }

        var packet = RelayFrame.EncodeRelayToClientDatagrams(from.EndpointId, datagrams);
        if (state.Active.TryEnqueue(packet))
        {
            Metrics.PacketForwarded(datagrams.Contents.Length);
            _sentTo.GetOrAdd(from.EndpointId, static _ => new ConcurrentDictionary<EndpointId, byte>())
                [destination] = 0;
        }
        else
        {
            // The destination is not draining its queue. Dropping is correct — this is an
            // unreliable datagram path and QUIC will retransmit — but it must be visible.
            Metrics.PacketDropped();
        }
    }

    private void Register(ClientSession session)
    {
        lock (_registry)
        {
            if (_clients.TryGetValue(session.EndpointId, out var state))
            {
                // The old connection is deactivated rather than closed: a client that reconnected
                // after a network change may still be reading on it, and if the new connection goes
                // first the old one is promoted back.
                var displaced = state.Replace(session);
                displaced.TryEnqueue(EncodeStatus(displaced.Version, RelayStatus.SameEndpointIdConnected));
            }
            else
            {
                _clients[session.EndpointId] = new EndpointState(session);
            }
        }
    }

    private void Unregister(ClientSession session)
    {
        List<EndpointId>? notify = null;

        lock (_registry)
        {
            if (!_clients.TryGetValue(session.EndpointId, out var state))
            {
                return;
            }

            if (state.Active != session)
            {
                state.RemoveInactive(session);
                return;
            }

            var promoted = state.PromoteInactive();
            if (promoted is not null)
            {
                promoted.TryEnqueue(EncodeStatus(promoted.Version, RelayStatus.Healthy));
                return;
            }

            _clients.TryRemove(session.EndpointId, out _);
            if (_sentTo.TryRemove(session.EndpointId, out var peers))
            {
                notify = [.. peers.Keys];
            }
        }

        if (notify is null)
        {
            return;
        }

        foreach (var peer in notify)
        {
            if (_clients.TryGetValue(peer, out var state))
            {
                state.Active.TryEnqueue(RelayFrame.EncodeEndpointGone(session.EndpointId));
            }
        }
    }

    private static byte[] EncodeStatus(RelayProtocolVersion version, RelayStatus status) =>
        version >= RelayProtocolVersion.V2
            ? RelayFrame.EncodeStatus(status)
            : RelayFrame.EncodeHealth(DescribeStatus(status));

    /// <summary>The text a v1 client sees, which is what iroh's <c>Display</c> for a status produces.</summary>
    private static string DescribeStatus(RelayStatus status) => status switch
    {
        RelayStatus.Healthy => "The connection is healthy and has recovered from previous problems",
        RelayStatus.SameEndpointIdConnected =>
            "Another endpoint connected with the same endpoint id. No more messages will be received.",
        _ => $"Unsupported health message ({(byte)status})",
    };

    private async ValueTask ThrottleAsync(ClientSession session, int bytes, CancellationToken cancellationToken)
    {
        var delay = session.ConsumeBudget(bytes);
        if (delay <= TimeSpan.Zero)
        {
            return;
        }

        // The client is not told: iroh's protocol has no frame that means "you are being
        // throttled", and picking an unassigned Status discriminant would be inventing wire format.
        // Slowing the reads down is what iroh's rate limiter does too.
        Metrics.ClientRateLimited();
        await Task.Delay(delay, _options.TimeProvider, cancellationToken).ConfigureAwait(false);
    }

    private async Task SendLoopAsync(ClientSession session, CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var frame in session.Outbound.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                await WebSocketFraming.SendAsync(session.Socket, frame, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or ObjectDisposedException)
        {
        }
    }

    private async Task PingLoopAsync(ClientSession session, CancellationTokenSource connection)
    {
        var cancellationToken = connection.Token;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                // Jittered, so that a relay restarting with thousands of clients does not ping them
                // all in the same millisecond forever after.
                var interval = RelayProtocol.PingInterval + TimeSpan.FromSeconds(RandomNumberGenerator.GetInt32(1, 6));
                await Task.Delay(interval, _options.TimeProvider, cancellationToken).ConfigureAwait(false);

                // A connection that is carrying traffic has already proved it is alive.
                if (_options.TimeProvider.GetUtcNow() - session.LastActivity < RelayProtocol.PingInterval)
                {
                    continue;
                }

                var payload = RandomNumberGenerator.GetBytes(RelayProtocol.PingPayloadSize);
                session.ExpectPong(payload);
                if (!session.TryEnqueue(RelayFrame.EncodePing(RelayFrameType.Ping, payload)))
                {
                    return;
                }

                await Task.Delay(RelayProtocol.PongTimeout, _options.TimeProvider, cancellationToken)
                    .ConfigureAwait(false);

                if (session.IsPongOutstanding)
                {
                    _logger.LogDebug("Endpoint {Endpoint} did not answer a ping.", session.EndpointId);
                    await connection.CancelAsync().ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private static async Task TryCloseAsync(WebSocket socket, WebSocketCloseStatus status, string description)
    {
        try
        {
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                await socket.CloseAsync(status, description, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (WebSocketException)
        {
        }
    }

    /// <summary>
    /// Every connection for one identity: the one that receives packets, and the ones it displaced.
    /// </summary>
    /// <remarks>
    /// Mutated only under the server's registry lock; <see cref="Active"/> is read without it on the
    /// forwarding path, which a reference read makes safe.
    /// </remarks>
    private sealed class EndpointState(ClientSession active)
    {
        private readonly List<ClientSession> _inactive = [];
        private ClientSession _active = active;

        public ClientSession Active => Volatile.Read(ref _active);

        public IEnumerable<ClientSession> All() => _inactive.Append(_active);

        public ClientSession Replace(ClientSession session)
        {
            var displaced = _active;
            _inactive.Add(displaced);
            Volatile.Write(ref _active, session);
            return displaced;
        }

        public ClientSession? PromoteInactive()
        {
            if (_inactive.Count == 0)
            {
                return null;
            }

            var promoted = _inactive[^1];
            _inactive.RemoveAt(_inactive.Count - 1);
            Volatile.Write(ref _active, promoted);
            return promoted;
        }

        public void RemoveInactive(ClientSession session) => _inactive.Remove(session);
    }

    private sealed class ClientSession
    {
        private readonly RelayServerOptions _options;
        private readonly Channel<byte[]> _outbound;
        private readonly Lock _budgetLock = new();
        private byte[]? _outstandingPing;
        private long _lastActivityTicks;
        private long _budgetBytes;
        private DateTimeOffset _budgetRefilledAt;

        public ClientSession(
            EndpointId endpointId,
            WebSocket socket,
            RelayProtocolVersion version,
            RelayServerOptions options)
        {
            EndpointId = endpointId;
            Socket = socket;
            Version = version;
            _options = options;
            _budgetBytes = options.ClientReceiveBurstBytes;
            _budgetRefilledAt = options.TimeProvider.GetUtcNow();
            _lastActivityTicks = _budgetRefilledAt.UtcTicks;

            _outbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.ClientSendQueueDepth)
            {
                // Dropping the newest packet is the right call for a datagram path: the alternative
                // is stalling every other client behind one that stopped reading.
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = true,
                SingleWriter = false,
            });
        }

        public EndpointId EndpointId { get; }

        public WebSocket Socket { get; }

        public RelayProtocolVersion Version { get; }

        public ChannelReader<byte[]> Outbound => _outbound.Reader;

        public DateTimeOffset LastActivity => new(Volatile.Read(ref _lastActivityTicks), TimeSpan.Zero);

        public bool IsPongOutstanding => Volatile.Read(ref _outstandingPing) is not null;

        public bool TryEnqueue(byte[] frame) => _outbound.Writer.TryWrite(frame);

        public void Close() => _outbound.Writer.TryComplete();

        public void MarkActive(DateTimeOffset now) => Volatile.Write(ref _lastActivityTicks, now.UtcTicks);

        public void ExpectPong(byte[] payload) => Volatile.Write(ref _outstandingPing, payload);

        public void PongReceived(ReadOnlySpan<byte> payload)
        {
            // Only the most recent ping matters; an older or forged pong is simply ignored.
            var outstanding = Volatile.Read(ref _outstandingPing);
            if (outstanding is not null && payload.SequenceEqual(outstanding))
            {
                Volatile.Write(ref _outstandingPing, null);
            }
        }

        /// <summary>
        /// Takes <paramref name="bytes"/> from the token bucket, returning how long the caller
        /// should wait before this traffic is within budget.
        /// </summary>
        public TimeSpan ConsumeBudget(int bytes)
        {
            var rate = _options.ClientReceiveBytesPerSecond;
            if (rate <= 0)
            {
                return TimeSpan.Zero;
            }

            lock (_budgetLock)
            {
                var now = _options.TimeProvider.GetUtcNow();
                var elapsed = (now - _budgetRefilledAt).TotalSeconds;
                if (elapsed > 0)
                {
                    _budgetBytes = Math.Min(
                        _options.ClientReceiveBurstBytes,
                        _budgetBytes + (long)(elapsed * rate));
                    _budgetRefilledAt = now;
                }

                _budgetBytes -= bytes;
                return _budgetBytes >= 0 ? TimeSpan.Zero : TimeSpan.FromSeconds(-_budgetBytes / (double)rate);
            }
        }
    }
}
