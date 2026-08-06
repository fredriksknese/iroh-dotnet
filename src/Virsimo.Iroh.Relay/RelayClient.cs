using System.Net.WebSockets;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Relay;

/// <summary>Datagrams delivered through a relay.</summary>
/// <param name="Source">The endpoint that sent them.</param>
/// <param name="Datagrams">The datagrams, with their ECN marking and any batch segment size.</param>
public readonly record struct RelayPacket(EndpointId Source, RelayDatagrams Datagrams)
{
    /// <summary>The datagram bytes, concatenated when this is a batch.</summary>
    public ReadOnlyMemory<byte> Payload => Datagrams.Contents;
}

/// <summary>Configuration for a <see cref="RelayClient"/>.</summary>
public sealed class RelayClientOptions
{
    /// <summary>How many inbound packets may queue before the oldest are dropped.</summary>
    public int ReceiveQueueDepth { get; set; } = 1024;

    /// <summary>How many outbound packets may queue while the connection is down.</summary>
    public int SendQueueDepth { get; set; } = 1024;

    /// <summary>How long a single connection attempt may take.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Initial delay before reconnecting; doubles up to <see cref="MaxReconnectDelay"/>.</summary>
    public TimeSpan InitialReconnectDelay { get; set; } = TimeSpan.FromMilliseconds(250);

    /// <summary>Ceiling for the reconnect backoff.</summary>
    public TimeSpan MaxReconnectDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The clock, injectable for tests.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Where the client logs.</summary>
    public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}

/// <summary>
/// Maintains a connection to one relay server, reconnecting on its own when the connection drops.
/// </summary>
/// <remarks>
/// <para>
/// Sending is best-effort: a packet queued while the connection is down may be dropped. That is the
/// right contract here, because what travels over a relay is QUIC datagrams, and QUIC already
/// handles loss.
/// </para>
/// <para>
/// The transport brings iroh's own relay client, so this one is not what a Virsimo.Iroh endpoint
/// relays through. It exists to exercise <see cref="RelayServer"/> against the same protocol from
/// the other side.
/// </para>
/// </remarks>
public sealed class RelayClient : IAsyncDisposable
{
    private readonly RelayUrl _url;
    private readonly SecretKey _secretKey;
    private readonly RelayClientOptions _options;
    private readonly ILogger<RelayClient> _logger;
    private readonly Channel<byte[]> _outbound;
    private readonly Channel<RelayPacket> _inbound;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly TaskCompletionSource _firstConnection =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private readonly Task _supervisor;
    private volatile bool _connected;
    private int _disposed;

    private RelayClient(RelayUrl url, SecretKey secretKey, RelayClientOptions options)
    {
        _url = url;
        _secretKey = secretKey;
        _options = options;
        _logger = options.LoggerFactory.CreateLogger<RelayClient>();

        _outbound = Channel.CreateBounded<byte[]>(new BoundedChannelOptions(options.SendQueueDepth)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });

        _inbound = Channel.CreateBounded<RelayPacket>(new BoundedChannelOptions(options.ReceiveQueueDepth)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleWriter = true,
        });

        _supervisor = Task.Run(() => SuperviseAsync(_shutdown.Token));
    }

    /// <summary>Starts a relay client. It connects in the background.</summary>
    public static RelayClient Start(RelayUrl url, SecretKey secretKey, RelayClientOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(url);
        ArgumentNullException.ThrowIfNull(secretKey);
        return new RelayClient(url, secretKey, options ?? new RelayClientOptions());
    }

    /// <summary>The relay this client talks to.</summary>
    public RelayUrl Url => _url;

    /// <summary>Whether the client currently has a working connection.</summary>
    public bool IsConnected => _connected;

    /// <summary>The protocol version negotiated on the current connection.</summary>
    public RelayProtocolVersion Version { get; private set; } = RelayProtocolVersion.V2;

    /// <summary>Packets other endpoints have sent us through this relay.</summary>
    public ChannelReader<RelayPacket> Packets => _inbound.Reader;

    /// <summary>Waits until the first connection is established.</summary>
    public async Task WaitUntilConnectedAsync(CancellationToken cancellationToken = default)
    {
        using var registration = cancellationToken.Register(
            static state => ((TaskCompletionSource)state!).TrySetCanceled(),
            _firstConnection);

        await _firstConnection.Task.ConfigureAwait(false);
    }

    /// <summary>
    /// Queues a datagram for <paramref name="destination"/>. Returns false when the queue was full
    /// and something had to be dropped.
    /// </summary>
    public bool Send(EndpointId destination, ReadOnlySpan<byte> payload) =>
        Send(destination, new RelayDatagrams(payload.ToArray()));

    /// <summary>
    /// Queues datagrams for <paramref name="destination"/>, preserving their ECN marking and batch
    /// segment size. Returns false when the queue was full and something had to be dropped.
    /// </summary>
    public bool Send(EndpointId destination, RelayDatagrams datagrams)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (datagrams.Contents.IsEmpty)
        {
            throw new ArgumentException("A relay datagram frame carries at least one byte.", nameof(datagrams));
        }

        if (EndpointId.Size + datagrams.EncodedLength > RelayProtocol.MaxPacketSize)
        {
            throw new ArgumentException(
                $"A relay frame body may be at most {RelayProtocol.MaxPacketSize} bytes.",
                nameof(datagrams));
        }

        return _outbound.Writer.TryWrite(RelayFrame.EncodeClientToRelayDatagrams(destination, datagrams));
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);
        _firstConnection.TrySetCanceled();

        try
        {
            await _supervisor.ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "The relay supervisor ended with an error.");
        }

        _outbound.Writer.TryComplete();
        _inbound.Writer.TryComplete();
        _shutdown.Dispose();
    }

    private async Task SuperviseAsync(CancellationToken cancellationToken)
    {
        var delay = _options.InitialReconnectDelay;

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await ConnectAndRunAsync(cancellationToken).ConfigureAwait(false);
                delay = _options.InitialReconnectDelay;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Relay connection to {Relay} failed.", _url);
            }
            finally
            {
                _connected = false;
            }

            try
            {
                await Task.Delay(delay, _options.TimeProvider, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, _options.MaxReconnectDelay.Ticks));
        }
    }

    private async Task ConnectAndRunAsync(CancellationToken cancellationToken)
    {
        using var socket = new ClientWebSocket();
        foreach (var version in RelayProtocol.SupportedVersions)
        {
            socket.Options.AddSubProtocol(version);
        }

        var uri = RelayProtocol.ToWebSocketUri(_url);

        using (var connecting = new TimeoutScope(_options.ConnectTimeout, _options.TimeProvider, cancellationToken))
        {
            await socket.ConnectAsync(uri, connecting.Token).ConfigureAwait(false);

            if (!RelayProtocol.TryParseVersion(socket.SubProtocol, out var negotiated))
            {
                throw new IrohProtocolException(
                    $"The relay at {_url} negotiated '{socket.SubProtocol}', which is not a relay protocol version.");
            }

            Version = negotiated;
            await HandshakeAsync(socket, connecting.Token).ConfigureAwait(false);
        }

        _connected = true;
        _firstConnection.TrySetResult();
        _logger.LogDebug("Connected to relay {Relay}, speaking {Version}.", _url, Version);

        var receiving = ReceiveLoopAsync(socket, cancellationToken);
        var sending = SendLoopAsync(socket, cancellationToken);

        await Task.WhenAny(receiving, sending).ConfigureAwait(false);
        _connected = false;
    }

    private async Task HandshakeAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        // The relay answers a challenge first, unless it already authenticated us from a header we
        // did not send — so a confirmation or a denial arriving straight away is legal too.
        var frame = await ReadHandshakeFrameAsync(socket, cancellationToken).ConfigureAwait(false);

        if (frame.Type == RelayFrameType.ServerChallenge)
        {
            var signature = RelayHandshake.SignChallenge(_secretKey, frame.Payload.Span);
            await WebSocketFraming
                .SendAsync(
                    socket,
                    RelayHandshake.EncodeClientAuth(_secretKey.PublicKey, signature),
                    cancellationToken)
                .ConfigureAwait(false);

            frame = await ReadHandshakeFrameAsync(socket, cancellationToken).ConfigureAwait(false);
        }

        switch (frame.Type)
        {
            case RelayFrameType.ServerConfirmsAuth:
                return;

            case RelayFrameType.ServerDeniesAuth:
                throw new IrohAuthenticationException($"The relay at {_url} refused this endpoint: {frame.Reason}");

            default:
                throw new IrohProtocolException($"Expected the relay to confirm or deny, got {frame.Type}.");
        }
    }

    private async Task<RelayHandshakeFrame> ReadHandshakeFrameAsync(
        WebSocket socket,
        CancellationToken cancellationToken)
    {
        var raw = await WebSocketFraming.ReceiveAsync(socket, cancellationToken).ConfigureAwait(false)
                  ?? throw new IrohConnectException($"The relay at {_url} closed the connection during the handshake.");

        return RelayHandshake.Decode(raw);
    }

    private async Task ReceiveLoopAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            var raw = await WebSocketFraming.ReceiveAsync(socket, cancellationToken).ConfigureAwait(false);
            if (raw is null)
            {
                return;
            }

            var frame = RelayFrame.DecodeFromRelay(raw, Version);

            switch (frame.Type)
            {
                case RelayFrameType.RelayToClientDatagram:
                case RelayFrameType.RelayToClientDatagramBatch:
                    _inbound.Writer.TryWrite(new RelayPacket(frame.EndpointId, frame.Datagrams));
                    break;

                case RelayFrameType.Ping:
                    _outbound.Writer.TryWrite(RelayFrame.EncodePing(RelayFrameType.Pong, frame.PingPayload.Span));
                    break;

                case RelayFrameType.EndpointGone:
                    _logger.LogDebug("{Endpoint} is no longer connected to {Relay}.", frame.EndpointId, _url);
                    break;

                case RelayFrameType.Status:
                    _logger.LogInformation("Relay {Relay} reports {Status}.", _url, frame.Status);
                    break;

                case RelayFrameType.Health:
                    _logger.LogInformation("Relay {Relay} reports a problem: {Problem}", _url, frame.Problem);
                    break;

                case RelayFrameType.Restarting:
                    _logger.LogInformation(
                        "Relay {Relay} is restarting; reconnect in {ReconnectIn}, keep trying for {TryFor}.",
                        _url,
                        frame.ReconnectIn,
                        frame.TryFor);
                    break;

                default:
                    break;
            }
        }
    }

    private async Task SendLoopAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        await foreach (var frame in _outbound.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            await WebSocketFraming.SendAsync(socket, frame, cancellationToken).ConfigureAwait(false);
        }
    }
}
