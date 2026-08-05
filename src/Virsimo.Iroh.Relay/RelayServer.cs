using System.Collections.Concurrent;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using Virsimo.Iroh.Base;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// Forwards packets between endpoints that cannot reach each other directly.
/// </summary>
/// <remarks>
/// A relay sees only ciphertext: the QUIC connection it carries is end-to-end encrypted between
/// the two endpoints, so the relay learns who is talking to whom but never what is said. It is a
/// fallback, not a transport — once the endpoints hole-punch a direct path the relay stops seeing
/// traffic.
/// </remarks>
public sealed class RelayServer : IAsyncDisposable
{
    private readonly RelayServerOptions _options;
    private readonly ILogger<RelayServer> _logger;
    private readonly ConcurrentDictionary<EndpointId, ClientSession> _clients = new();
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

    /// <summary>How many clients are currently connected.</summary>
    public int ConnectedClients => _clients.Count;

    /// <summary>Whether a given endpoint is connected to this relay right now.</summary>
    public bool IsConnected(EndpointId endpointId) => _clients.ContainsKey(endpointId);

    /// <summary>
    /// Handles an inbound websocket request. Map this onto <see cref="RelayProtocol.RelayPath"/>.
    /// </summary>
    public async Task HandleAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!context.WebSockets.IsWebSocketRequest)
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("This endpoint speaks the iroh-dotnet relay protocol over websockets.")
                .ConfigureAwait(false);
            return;
        }

        var observed = new IPEndPoint(
            context.Connection.RemoteIpAddress ?? IPAddress.Loopback,
            context.Connection.RemotePort);

        using var socket = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted, _shutdown.Token);

        await ServeAsync(socket, observed, linked.Token).ConfigureAwait(false);
    }

    /// <summary>
    /// Reports how the relay sees the caller's address. This is the STUN-equivalent an endpoint
    /// uses to learn its own public address before hole-punching.
    /// </summary>
    public static Task HandleProbeAsync(HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        var address = context.Connection.RemoteIpAddress ?? IPAddress.Loopback;
        return context.Response.WriteAsync($"{new IPEndPoint(address, context.Connection.RemotePort)}");
    }

    private async Task ServeAsync(WebSocket socket, IPEndPoint observed, CancellationToken cancellationToken)
    {
        EndpointId endpointId;
        try
        {
            endpointId = await AuthenticateAsync(socket, observed, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IrohException or OperationCanceledException or WebSocketException)
        {
            Metrics.ClientRejected();
            _logger.LogDebug(ex, "A client failed authentication.");
            await TryCloseAsync(socket, WebSocketCloseStatus.PolicyViolation, "authentication failed")
                .ConfigureAwait(false);
            return;
        }

        var session = new ClientSession(endpointId, socket, _options);

        // A second connection for the same identity replaces the first: that is what a client
        // reconnecting after a network change looks like, and keeping the stale one would send
        // packets into a socket nobody is reading.
        if (_clients.TryGetValue(endpointId, out var previous))
        {
            _clients.TryRemove(new KeyValuePair<EndpointId, ClientSession>(endpointId, previous));
            previous.Close();
        }

        _clients[endpointId] = session;
        Metrics.ClientAccepted();
        _logger.LogDebug("Client {Endpoint} connected from {Address}.", endpointId, observed);

        try
        {
            var sending = SendLoopAsync(session, cancellationToken);
            await ReceiveLoopAsync(session, cancellationToken).ConfigureAwait(false);
            session.Close();
            await sending.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is WebSocketException or OperationCanceledException or IrohProtocolException)
        {
            _logger.LogDebug(ex, "Client {Endpoint} disconnected.", endpointId);
        }
        finally
        {
            _clients.TryRemove(new KeyValuePair<EndpointId, ClientSession>(endpointId, session));
            session.Dispose();
            _logger.LogDebug("Client {Endpoint} disconnected.", endpointId);
        }
    }

    private async Task<EndpointId> AuthenticateAsync(
        WebSocket socket,
        IPEndPoint observed,
        CancellationToken cancellationToken)
    {
        using var handshake = new TimeoutScope(_options.HandshakeTimeout, _options.TimeProvider, cancellationToken);

        var challenge = RandomNumberGenerator.GetBytes(RelayProtocol.ChallengeSize);
        await WebSocketFraming.SendAsync(socket, RelayFrame.EncodeServerChallenge(challenge), handshake.Token)
            .ConfigureAwait(false);

        var raw = await WebSocketFraming.ReceiveAsync(socket, handshake.Token).ConfigureAwait(false)
                  ?? throw new IrohProtocolException("The client closed the connection during the handshake.");

        var frame = RelayFrame.Decode(raw);
        if (frame.Type != RelayFrameType.ClientInfo)
        {
            throw new IrohProtocolException($"Expected ClientInfo, got {frame.Type}.");
        }

        var message = RelayProtocol.BuildAuthMessage(challenge);
        if (!Ed25519SignatureScheme.Instance.Verify(frame.EndpointId.Span, message, frame.Payload.Span))
        {
            throw new IrohAuthenticationException(
                $"{frame.EndpointId} did not sign the challenge correctly.");
        }

        await WebSocketFraming.SendAsync(socket, RelayFrame.EncodeServerInfo(observed), handshake.Token)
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

            var frame = RelayFrame.Decode(raw);

            switch (frame.Type)
            {
                case RelayFrameType.SendPacket:
                    await ThrottleAsync(session, raw.Length, cancellationToken).ConfigureAwait(false);
                    Forward(session, frame);
                    break;

                case RelayFrameType.Ping:
                    session.TryEnqueue(RelayFrame.EncodePing(RelayFrameType.Pong, frame.Payload.Span));
                    break;

                case RelayFrameType.Pong:
                    break;

                default:
                    throw new IrohProtocolException($"A client may not send {frame.Type}.");
            }
        }
    }

    private void Forward(ClientSession from, RelayFrame frame)
    {
        if (!_clients.TryGetValue(frame.EndpointId, out var destination))
        {
            Metrics.PacketUndeliverable();
            from.TryEnqueue(RelayFrame.EncodeEndpointGone(frame.EndpointId));
            return;
        }

        var packet = RelayFrame.EncodePacket(RelayFrameType.RecvPacket, from.EndpointId, frame.Payload.Span);

        if (destination.TryEnqueue(packet))
        {
            Metrics.PacketForwarded(frame.Payload.Length);
        }
        else
        {
            // The destination is not draining its queue. Dropping is correct — this is an
            // unreliable datagram path and QUIC will retransmit — but it must be visible.
            Metrics.PacketDropped();
            NotifyRateLimited(destination, "Your relay receive queue is full; packets are being dropped.");
        }
    }

    private async ValueTask ThrottleAsync(ClientSession session, int bytes, CancellationToken cancellationToken)
    {
        var delay = session.ConsumeBudget(bytes);
        if (delay <= TimeSpan.Zero)
        {
            return;
        }

        Metrics.ClientRateLimited();
        NotifyRateLimited(
            session,
            "The relay is rate-limiting this endpoint; outbound relay traffic is being throttled. " +
            "Send less data over the relay, or raise ClientReceiveBytesPerSecond if you operate this relay.");

        await Task.Delay(delay, _options.TimeProvider, cancellationToken).ConfigureAwait(false);
    }

    private void NotifyRateLimited(ClientSession session, string message)
    {
        if (session.ShouldSendRateLimitNotice(_options.TimeProvider.GetUtcNow(), _options.RateLimitNoticeInterval))
        {
            session.TryEnqueue(RelayFrame.EncodeStatus(RelayStatusCode.RateLimited, message));
        }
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

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        foreach (var session in _clients.Values)
        {
            session.TryEnqueue(RelayFrame.EncodeStatus(RelayStatusCode.GoingAway, "The relay is shutting down."));
            session.Close();
        }

        _clients.Clear();
        _shutdown.Dispose();
        Metrics.Dispose();
    }

    private sealed class ClientSession : IDisposable
    {
        private readonly RelayServerOptions _options;
        private readonly Channel<byte[]> _outbound;
        private long _budgetBytes;
        private DateTimeOffset _budgetRefilledAt;
        private DateTimeOffset _lastRateLimitNotice = DateTimeOffset.MinValue;

        public ClientSession(EndpointId endpointId, WebSocket socket, RelayServerOptions options)
        {
            EndpointId = endpointId;
            Socket = socket;
            _options = options;
            _budgetBytes = options.ClientReceiveBurstBytes;
            _budgetRefilledAt = options.TimeProvider.GetUtcNow();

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

        public ChannelReader<byte[]> Outbound => _outbound.Reader;

        public bool TryEnqueue(byte[] frame) => _outbound.Writer.TryWrite(frame);

        public void Close() => _outbound.Writer.TryComplete();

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

            lock (_outbound)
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
                if (_budgetBytes >= 0)
                {
                    return TimeSpan.Zero;
                }

                return TimeSpan.FromSeconds(-_budgetBytes / (double)rate);
            }
        }

        public bool ShouldSendRateLimitNotice(DateTimeOffset now, TimeSpan interval)
        {
            lock (_outbound)
            {
                if (now - _lastRateLimitNotice < interval)
                {
                    return false;
                }

                _lastRateLimitNotice = now;
                return true;
            }
        }

        public void Dispose() => Close();
    }
}
