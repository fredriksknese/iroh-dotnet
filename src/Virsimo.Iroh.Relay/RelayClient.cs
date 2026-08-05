using System.Net;
using System.Net.WebSockets;
using System.Threading.Channels;
using Virsimo.Iroh.Base;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Relay;

/// <summary>A packet delivered through a relay.</summary>
public readonly record struct RelayPacket(EndpointId Source, ReadOnlyMemory<byte> Payload);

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
/// Sending is best-effort: a packet queued while the connection is down may be dropped. That is
/// the right contract here, because what travels over a relay is QUIC datagrams, and QUIC already
/// handles loss.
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
    private bool _rateLimitReported;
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

    /// <summary>
    /// How this relay sees our address. This is the public address hole-punching aims at, and it
    /// is only known once connected.
    /// </summary>
    public IPEndPoint? ObservedAddress { get; private set; }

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
    /// Queues a packet for <paramref name="destination"/>. Returns false when the queue was full
    /// and something had to be dropped.
    /// </summary>
    public bool Send(EndpointId destination, ReadOnlySpan<byte> payload)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        if (payload.Length > RelayProtocol.MaxPacketSize)
        {
            throw new ArgumentException(
                $"A relay packet may be at most {RelayProtocol.MaxPacketSize} bytes.",
                nameof(payload));
        }

        return _outbound.Writer.TryWrite(
            RelayFrame.EncodePacket(RelayFrameType.SendPacket, destination, payload));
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
        var uri = RelayProtocol.ToWebSocketUri(_url);

        using (var connecting = new TimeoutScope(_options.ConnectTimeout, _options.TimeProvider, cancellationToken))
        {
            await socket.ConnectAsync(uri, connecting.Token).ConfigureAwait(false);
            ObservedAddress = await HandshakeAsync(socket, connecting.Token).ConfigureAwait(false);
        }

        _connected = true;
        _firstConnection.TrySetResult();
        _logger.LogDebug("Connected to relay {Relay}; it sees us at {Observed}.", _url, ObservedAddress);

        var receiving = ReceiveLoopAsync(socket, cancellationToken);
        var sending = SendLoopAsync(socket, cancellationToken);

        await Task.WhenAny(receiving, sending).ConfigureAwait(false);
        _connected = false;
    }

    private async Task<IPEndPoint> HandshakeAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        var challengeFrame = await WebSocketFraming.ReceiveAsync(socket, cancellationToken).ConfigureAwait(false)
                             ?? throw new IrohProtocolException("The relay closed the connection immediately.");

        var challenge = RelayFrame.Decode(challengeFrame);
        if (challenge.Type != RelayFrameType.ServerChallenge)
        {
            throw new IrohProtocolException($"Expected a ServerChallenge, got {challenge.Type}.");
        }

        var signature = _secretKey.Sign(RelayProtocol.BuildAuthMessage(challenge.Payload.Span));
        await WebSocketFraming
            .SendAsync(socket, RelayFrame.EncodeClientInfo(_secretKey.PublicKey, signature), cancellationToken)
            .ConfigureAwait(false);

        var infoFrame = await WebSocketFraming.ReceiveAsync(socket, cancellationToken).ConfigureAwait(false)
                        ?? throw new IrohAuthenticationException(
                            $"The relay at {_url} rejected this endpoint's identity.");

        var info = RelayFrame.Decode(infoFrame);
        if (info.Type == RelayFrameType.Status)
        {
            throw new IrohConnectException($"The relay at {_url} refused the connection: {info.Message}");
        }

        if (info.Type != RelayFrameType.ServerInfo || info.ObservedAddress is null)
        {
            throw new IrohProtocolException($"Expected a ServerInfo, got {info.Type}.");
        }

        return info.ObservedAddress;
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

            var frame = RelayFrame.Decode(raw);

            switch (frame.Type)
            {
                case RelayFrameType.RecvPacket:
                    _inbound.Writer.TryWrite(new RelayPacket(frame.EndpointId, frame.Payload));
                    break;

                case RelayFrameType.Ping:
                    _outbound.Writer.TryWrite(RelayFrame.EncodePing(RelayFrameType.Pong, frame.Payload.Span));
                    break;

                case RelayFrameType.EndpointGone:
                    _logger.LogDebug("{Endpoint} is no longer connected to {Relay}.", frame.EndpointId, _url);
                    break;

                case RelayFrameType.Status:
                    HandleStatus(frame);
                    break;

                default:
                    break;
            }
        }
    }

    private void HandleStatus(RelayFrame frame)
    {
        if (frame.StatusCode == RelayStatusCode.RateLimited)
        {
            // Once per relay, as a warning: repeated at packet rate this would be noise, and
            // silently swallowing it is how upstream ended up unable to explain slow relays
            // (n0-computer/iroh#4454, #4433).
            if (_rateLimitReported)
            {
                return;
            }

            _rateLimitReported = true;
            _logger.LogWarning("Relay {Relay}: {Message}", _url, frame.Message);
            return;
        }

        _logger.LogInformation("Relay {Relay} reported {Code}: {Message}", _url, frame.StatusCode, frame.Message);
    }

    private async Task SendLoopAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        await foreach (var frame in _outbound.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
        {
            await WebSocketFraming.SendAsync(socket, frame, cancellationToken).ConfigureAwait(false);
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
}
