using System.Net;
using System.Net.NetworkInformation;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;
using Iroh.Base;
using Iroh.Net.Discovery;
using Iroh.Net.Tls;
using Iroh.Relay;
using Microsoft.Extensions.Logging;

namespace Iroh.Net;

/// <summary>
/// The main entry point: binds a local socket, dials peers by <see cref="EndpointId"/> and accepts
/// connections from them.
/// </summary>
/// <remarks>
/// Create one per application and share it — connections and address state are per-endpoint, so
/// several endpoints in one process duplicate work without gaining anything.
/// </remarks>
public sealed class Endpoint : IAsyncDisposable
{
    private readonly EndpointOptions _options;
    private readonly X509Certificate2 _certificate;
    private readonly QuicListener? _listener;
    private readonly Channel<Connection>? _accepted;
    private readonly CancellationTokenSource _shutdown = new();
    private readonly ILogger<Endpoint> _logger;
    private readonly Task? _acceptLoop;
    private int _disposed;

    private readonly RelayClient? _relayClient;
    private readonly MagicSocket? _magicSocket;

    private Endpoint(
        EndpointOptions options,
        SecretKey secretKey,
        X509Certificate2 certificate,
        QuicListener? listener)
    {
        _options = options;
        _certificate = certificate;
        _listener = listener;
        _logger = options.LoggerFactory.CreateLogger<Endpoint>();
        SecretKey = secretKey;

        if (options.RelayUrl is { } relayUrl)
        {
            var relayOptions = options.RelayClientOptions ?? new RelayClientOptions
            {
                TimeProvider = options.TimeProvider,
                LoggerFactory = options.LoggerFactory,
            };

            _relayClient = RelayClient.Start(relayUrl, secretKey, relayOptions);
            _magicSocket = new MagicSocket(
                secretKey,
                _relayClient,
                GetInjectTarget(listener),
                new MagicSocketOptions
                {
                    EnableHolePunching = options.EnableHolePunching,
                    AddressFilter = options.AddressFilter,
                    TimeProvider = options.TimeProvider,
                },
                _logger);
        }

        if (listener is not null)
        {
            _accepted = Channel.CreateBounded<Connection>(new BoundedChannelOptions(options.AcceptQueueCapacity)
            {
                // Backpressure rather than silent loss: a full queue slows the accept loop instead
                // of dropping a peer that already completed a handshake.
                FullMode = BoundedChannelFullMode.Wait,
                SingleReader = false,
                SingleWriter = true,
            });

            _acceptLoop = Task.Run(() => AcceptLoopAsync(_shutdown.Token));
        }
    }

    /// <summary>This endpoint's identity.</summary>
    public EndpointId EndpointId => SecretKey.PublicKey;

    /// <summary>This endpoint's key.</summary>
    public SecretKey SecretKey { get; }

    /// <summary>Whether this endpoint accepts inbound connections.</summary>
    public bool IsListening => _listener is not null;

    /// <summary>The ALPN protocols this endpoint negotiates on inbound connections.</summary>
    public IReadOnlyList<string> Alpns => [.. _options.Alpns];

    /// <summary>The socket address the endpoint listens on, or null when it only dials.</summary>
    public IPEndPoint? BoundAddress => _listener?.LocalEndPoint;

    /// <summary>
    /// The address to hand to a peer that wants to dial this endpoint.
    /// </summary>
    /// <remarks>
    /// Local, link-local and loopback addresses are included on purpose: they are exactly what
    /// makes a LAN or same-host connection work, and discarding them is upstream's
    /// n0-computer/iroh#3457 and #3541.
    /// </remarks>
    public EndpointAddr Address => new(EndpointId, GetLocalAddresses(), _options.RelayUrl);

    /// <summary>
    /// Whether this endpoint is reachable by peers that cannot see it directly.
    /// </summary>
    /// <remarks>
    /// Deliberately precise, because upstream's equivalent is not
    /// (n0-computer/iroh#3713): this is true when the endpoint holds a live relay connection, so a
    /// peer holding its address can reach it even through a NAT. It says nothing about direct
    /// paths, which may work perfectly well while this is false.
    /// </remarks>
    public bool IsOnline => _relayClient?.IsConnected ?? false;

    /// <summary>
    /// How this endpoint's relay sees its public address, once the relay connection is up.
    /// </summary>
    public IPEndPoint? ObservedAddress => _relayClient?.ObservedAddress;

    /// <summary>
    /// The addresses this endpoint offers to peers for hole-punching, after filtering.
    /// </summary>
    public IReadOnlyList<IPEndPoint> HolePunchingCandidates => _magicSocket?.LocalCandidates ?? [];

    /// <summary>
    /// The direct address in use for a peer, or null while its traffic still goes via the relay.
    /// </summary>
    public IPEndPoint? GetDirectAddress(EndpointId peer) => _magicSocket?.GetDirectAddress(peer);

    /// <summary>A ticket carrying <see cref="Address"/>.</summary>
    public EndpointTicket Ticket => new(Address);

    /// <summary>Binds an endpoint.</summary>
    /// <remarks>
    /// This never waits on discovery or address probing; upstream sees multi-second binds because
    /// startup blocks on network work (n0-computer/iroh#4049, #4246).
    /// </remarks>
    public static async Task<Endpoint> BindAsync(
        EndpointOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new EndpointOptions();

        if (!QuicListener.IsSupported || !QuicConnection.IsSupported)
        {
            throw new IrohException(
                "QUIC is not available on this machine. iroh-dotnet needs MsQuic with TLS 1.3: " +
                "on Windows that means Windows 11 or Server 2022 and later, and on Linux the " +
                "libmsquic package.");
        }

        var secretKey = options.SecretKey ?? SecretKey.Generate();
        var certificate = EndpointCertificate.Create(secretKey, options.TimeProvider);

        QuicListener? listener = null;
        if (options.Alpns.Count > 0)
        {
            try
            {
                listener = await ListenAsync(options, certificate, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                certificate.Dispose();
                throw;
            }
        }

        return new Endpoint(options, secretKey, certificate, listener);
    }

    /// <summary>
    /// Dials <paramref name="address"/> and returns once the peer's identity is verified.
    /// </summary>
    public async Task<Connection> ConnectAsync(
        EndpointAddr address,
        string alpn,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentException.ThrowIfNullOrEmpty(alpn);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        using var linked = new TimeoutScope(
            _options.ConnectTimeout,
            _options.TimeProvider,
            cancellationToken,
            _shutdown.Token);

        var candidates = _options.ForceRelay ? [] : address.DirectAddresses.ToList();
        if (candidates.Count == 0 && !_options.ForceRelay)
        {
            var resolved = await ResolveAsync(address.EndpointId, linked.Token).ConfigureAwait(false);
            candidates.AddRange(resolved.SelectMany(r => r.DirectAddresses).Distinct());
        }

        var canRelay = _magicSocket is not null;
        if (candidates.Count == 0 && !canRelay)
        {
            throw new NoAddressesException(address.EndpointId);
        }

        var failures = new List<Exception>();
        foreach (var candidate in candidates)
        {
            linked.Token.ThrowIfCancellationRequested();

            try
            {
                return await ConnectToAsync(candidate, address.EndpointId, alpn, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                failures.Add(new IrohConnectException(
                    $"Connecting to {address.EndpointId.ToShortString()} at {candidate} timed out after " +
                    $"{_options.ConnectTimeout.TotalSeconds:0.#}s."));
                break;
            }
            catch (Exception ex) when (ex is QuicException or IrohException or System.Net.Sockets.SocketException)
            {
                _logger.LogDebug(ex, "Dialling {Endpoint} at {Address} failed.", address.EndpointId, candidate);
                failures.Add(ex);
            }
        }

        // No direct path worked. Fall back to the relay, which is the whole point of having one.
        if (canRelay && !cancellationToken.IsCancellationRequested)
        {
            try
            {
                return await ConnectViaRelayAsync(address.EndpointId, alpn, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                failures.Add(new IrohConnectException(
                    $"Reaching {address.EndpointId.ToShortString()} through relay {_options.RelayUrl} timed out. " +
                    "The peer may not be connected to the same relay."));
            }
            catch (Exception ex) when (ex is QuicException or IrohException or System.Net.Sockets.SocketException)
            {
                failures.Add(ex);
            }
        }

        var attempted = candidates.Count + (canRelay ? 1 : 0);
        throw new IrohConnectException(
            $"Could not connect to {address.EndpointId} over any of {attempted} path(s).",
            failures.Count == 1 ? failures[0] : new AggregateException(failures));
    }

    /// <summary>
    /// Dials an endpoint known only by its identity, using the configured discovery providers.
    /// </summary>
    public Task<Connection> ConnectAsync(
        EndpointId endpointId,
        string alpn,
        CancellationToken cancellationToken = default) =>
        ConnectAsync(new EndpointAddr(endpointId), alpn, cancellationToken);

    /// <summary>Accepts the next inbound connection.</summary>
    public async ValueTask<Connection> AcceptAsync(CancellationToken cancellationToken = default)
    {
        if (_accepted is null)
        {
            throw new IrohException(
                "This endpoint is not listening. Add at least one protocol to EndpointOptions.Alpns " +
                "before binding if you want to accept connections.");
        }

        try
        {
            return await _accepted.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException)
        {
            throw new EndpointClosedException();
        }
    }

    /// <summary>Closes the endpoint and stops accepting connections.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        if (_magicSocket is not null)
        {
            await _magicSocket.DisposeAsync().ConfigureAwait(false);
        }

        if (_relayClient is not null)
        {
            await _relayClient.DisposeAsync().ConfigureAwait(false);
        }

        if (_listener is not null)
        {
            await _listener.DisposeAsync().ConfigureAwait(false);
        }

        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop.ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                // Closing an endpoint must succeed regardless of how the accept loop ended.
                _logger.LogDebug(ex, "The accept loop ended with an error.");
            }
        }

        // Drain anything accepted but never handed out, so those peers get a close frame instead
        // of a silent timeout.
        if (_accepted is not null)
        {
            _accepted.Writer.TryComplete();
            while (_accepted.Reader.TryRead(out var pending))
            {
                await pending.DisposeAsync().ConfigureAwait(false);
            }
        }

        _certificate.Dispose();
        _shutdown.Dispose();
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => CloseAsync();

    private static async Task<QuicListener> ListenAsync(
        EndpointOptions options,
        X509Certificate2 certificate,
        CancellationToken cancellationToken)
    {
        var protocols = options.Alpns.Select(a => new SslApplicationProtocol(a)).ToList();
        var bindAddress = options.BindAddress ?? new IPEndPoint(IPAddress.IPv6Any, 0);

        try
        {
            return await ListenAtAsync(bindAddress).ConfigureAwait(false);
        }
        catch (Exception ex) when (options.BindAddress is null && ex is System.Net.Sockets.SocketException or QuicException)
        {
            // A freshly assigned IPv6 address that is still tentative, or a host with IPv6
            // switched off, fails here with an opaque error upstream (n0-computer/iroh#4369).
            // Falling back to IPv4 keeps the endpoint usable and says why in the logs.
            var logger = options.LoggerFactory.CreateLogger<Endpoint>();
            logger.LogWarning(
                ex,
                "Binding to [::] failed, falling back to IPv4. IPv6 peers will not be reachable.");
            return await ListenAtAsync(new IPEndPoint(IPAddress.Any, 0)).ConfigureAwait(false);
        }

        async Task<QuicListener> ListenAtAsync(IPEndPoint endPoint) =>
            await QuicListener.ListenAsync(
                new QuicListenerOptions
                {
                    ListenEndPoint = endPoint,
                    ApplicationProtocols = protocols,
                    ListenBacklog = options.AcceptQueueCapacity,
                    ConnectionOptionsCallback = (_, _, _) => ValueTask.FromResult(
                        new QuicServerConnectionOptions
                        {
                            DefaultStreamErrorCode = 0,
                            DefaultCloseErrorCode = 0,
                            IdleTimeout = options.IdleTimeout,
                            KeepAliveInterval = options.KeepAliveInterval,
                            MaxInboundBidirectionalStreams = options.MaxInboundBidirectionalStreams,
                            MaxInboundUnidirectionalStreams = options.MaxInboundUnidirectionalStreams,
                            ServerAuthenticationOptions = new SslServerAuthenticationOptions
                            {
                                ApplicationProtocols = protocols,
                                ServerCertificate = certificate,
                                ClientCertificateRequired = true,
                                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                                RemoteCertificateValidationCallback = (_, peerCertificate, _, _) =>
                                    EndpointCertificate.TryGetEndpointId(
                                        peerCertificate as X509Certificate2,
                                        out _,
                                        out _,
                                        options.TimeProvider),
                            },
                        }),
                },
                cancellationToken).ConfigureAwait(false);
    }

    private async Task<Connection> ConnectViaRelayAsync(
        EndpointId peer,
        string alpn,
        CancellationToken cancellationToken)
    {
        var relay = _relayClient!;
        var magic = _magicSocket!;

        if (!relay.IsConnected)
        {
            using var waiting = new TimeoutScope(_options.RelayConnectTimeout, _options.TimeProvider, cancellationToken);
            await relay.WaitUntilConnectedAsync(waiting.Token).ConfigureAwait(false);
        }

        // QUIC dials a loopback address; the shim behind it is what actually reaches the peer.
        var dialAddress = magic.GetDialAddress(peer);
        _logger.LogDebug("Dialling {Peer} through relay {Relay}.", peer, relay.Url);

        // Start hole-punching straight away rather than after the connection settles: the sooner
        // a direct path exists, the less traffic the relay carries.
        magic.StartHolePunching(peer);

        return await ConnectToAsync(dialAddress, peer, alpn, cancellationToken).ConfigureAwait(false);
    }

    private static IPEndPoint? GetInjectTarget(QuicListener? listener)
    {
        // Where relayed packets are handed to the local QUIC listener. It has to be an address the
        // listener actually accepts on, in the same family as the shim socket.
        if (listener?.LocalEndPoint is not { } bound)
        {
            return null;
        }

        if (bound.Address.Equals(IPAddress.IPv6Any))
        {
            return new IPEndPoint(IPAddress.IPv6Loopback, bound.Port);
        }

        if (bound.Address.Equals(IPAddress.Any))
        {
            return new IPEndPoint(IPAddress.Loopback, bound.Port);
        }

        return bound;
    }

    private async Task<Connection> ConnectToAsync(
        IPEndPoint remote,
        EndpointId expected,
        string alpn,
        CancellationToken cancellationToken)
    {
        var protocol = new SslApplicationProtocol(alpn);

        QuicConnection quic;
        try
        {
            quic = await OpenAsync().ConfigureAwait(false);
        }
        catch (AuthenticationException ex)
        {
            // The TLS layer rejected the peer — in practice, our own validation callback refusing
            // an identity that does not match the one we dialled. Surface that as an iroh error
            // instead of leaking the platform exception to callers.
            throw new IrohAuthenticationException(
                $"{remote} did not prove it is {expected}. Either the address belongs to a " +
                "different endpoint, or its certificate is not bound to that identity.",
                ex);
        }

        return await FinishAsync(quic, ConnectionDirection.Outbound, expected, cancellationToken)
            .ConfigureAwait(false);

        async Task<QuicConnection> OpenAsync() => await QuicConnection.ConnectAsync(
            new QuicClientConnectionOptions
            {
                RemoteEndPoint = remote,
                DefaultStreamErrorCode = 0,
                DefaultCloseErrorCode = 0,
                IdleTimeout = _options.IdleTimeout,
                KeepAliveInterval = _options.KeepAliveInterval,
                MaxInboundBidirectionalStreams = _options.MaxInboundBidirectionalStreams,
                MaxInboundUnidirectionalStreams = _options.MaxInboundUnidirectionalStreams,
                ClientAuthenticationOptions = new SslClientAuthenticationOptions
                {
                    ApplicationProtocols = [protocol],
                    TargetHost = expected.ToString(),
                    ClientCertificates = [_certificate],
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    RemoteCertificateValidationCallback = (_, peerCertificate, _, _) =>
                        EndpointCertificate.TryGetEndpointId(
                            peerCertificate as X509Certificate2,
                            out _,
                            out var actual,
                            _options.TimeProvider) &&
                        actual == expected,
                },
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<Connection> FinishAsync(
        QuicConnection quic,
        ConnectionDirection direction,
        EndpointId? expected,
        CancellationToken cancellationToken)
    {
        if (!EndpointCertificate.TryGetEndpointId(
                quic.RemoteCertificate as X509Certificate2,
                out var error,
                out var remoteId,
                _options.TimeProvider))
        {
            await quic.DisposeAsync().ConfigureAwait(false);
            throw new IrohAuthenticationException(error);
        }

        if (expected is { } wanted && remoteId != wanted)
        {
            await quic.DisposeAsync().ConfigureAwait(false);
            throw new IrohAuthenticationException(
                $"Connected to {remoteId} but expected {wanted}.");
        }

        if (_options.EndpointIdValidator is { } validator)
        {
            var allowed = await validator
                .IsAllowedAsync(remoteId, quic.RemoteEndPoint, direction, cancellationToken)
                .ConfigureAwait(false);

            if (!allowed)
            {
                await quic.CloseAsync(0, cancellationToken).ConfigureAwait(false);
                await quic.DisposeAsync().ConfigureAwait(false);
                throw new IrohAuthenticationException($"Connection with {remoteId} was rejected by policy.");
            }
        }

        return new Connection(quic, remoteId, direction);
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        if (_listener is null || _accepted is null)
        {
            return;
        }

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                QuicConnection quic;
                try
                {
                    quic = await _listener.AcceptConnectionAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is AuthenticationException or QuicException)
                {
                    // One peer failing its handshake — a wrong identity, an unsupported ALPN, a
                    // dial that gave up mid-flight — must never take the listener down with it.
                    // Losing the accept loop here would silently make the endpoint unreachable
                    // for every other peer.
                    _logger.LogDebug(ex, "An inbound handshake failed.");
                    continue;
                }

                Connection connection;
                try
                {
                    connection = await FinishAsync(quic, ConnectionDirection.Inbound, null, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (IrohAuthenticationException ex)
                {
                    _logger.LogDebug(ex, "Rejected an inbound connection.");
                    continue;
                }

                _logger.LogDebug(
                    "Accepted {Alpn} connection from {Endpoint}.",
                    connection.Alpn,
                    connection.RemoteEndpointId);

                await _accepted.Writer.WriteAsync(connection, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (ObjectDisposedException)
        {
            // The listener was disposed while we were waiting on it: a normal shutdown.
        }
        finally
        {
            _accepted.Writer.TryComplete();
        }
    }

    private async Task<IReadOnlyList<EndpointAddr>> ResolveAsync(
        EndpointId endpointId,
        CancellationToken cancellationToken)
    {
        if (_options.Discovery.Count == 0)
        {
            return [];
        }

        using var timeout = new TimeoutScope(
            _options.DiscoveryTimeout,
            _options.TimeProvider,
            cancellationToken,
            _shutdown.Token);

        var results = new List<EndpointAddr>();
        foreach (var provider in _options.Discovery)
        {
            try
            {
                await foreach (var address in provider
                                   .ResolveAsync(endpointId, timeout.Token)
                                   .ConfigureAwait(false))
                {
                    if (address.EndpointId == endpointId && address.HasAddressingInformation)
                    {
                        results.Add(address);
                    }
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                _logger.LogDebug("Discovery provider {Provider} timed out for {Endpoint}.", provider.Name, endpointId);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _logger.LogDebug(ex, "Discovery provider {Provider} failed for {Endpoint}.", provider.Name, endpointId);
            }

            // Stop at the first provider that produced something usable rather than paying for
            // every provider on every dial.
            if (results.Count > 0)
            {
                break;
            }
        }

        return results;
    }

    private IReadOnlyList<IPEndPoint> GetLocalAddresses()
    {
        var bound = BoundAddress;
        if (bound is null)
        {
            return [];
        }

        if (!bound.Address.Equals(IPAddress.Any) && !bound.Address.Equals(IPAddress.IPv6Any))
        {
            return [bound];
        }

        var addresses = new List<IPEndPoint>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
            {
                continue;
            }

            foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
            {
                var address = unicast.Address;
                if (address.IsIPv6Multicast || address.IsIPv6SiteLocal)
                {
                    continue;
                }

                if (bound.Address.Equals(IPAddress.Any) &&
                    address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    continue;
                }

                addresses.Add(new IPEndPoint(address, bound.Port));
            }
        }

        if (addresses.Count == 0)
        {
            addresses.Add(new IPEndPoint(IPAddress.Loopback, bound.Port));
        }

        return addresses;
    }
}
