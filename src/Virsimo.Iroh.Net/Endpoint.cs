using System.Runtime.InteropServices;
using System.Text;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;
using Virsimo.Iroh.Net.Native;
using Microsoft.Extensions.Logging;

namespace Virsimo.Iroh.Net;

/// <summary>
/// A bound endpoint: an identity, a set of sockets, and the ability to dial and accept peers by
/// public key.
/// </summary>
/// <remarks>
/// <para>
/// The transport underneath is iroh's own, reached through a native library. That is what makes a
/// connection from here indistinguishable from a connection between two Rust endpoints: the same
/// QUIC implementation, the same TLS raw public keys, the same relay protocol, the same path
/// discovery.
/// </para>
/// <para>
/// Everything above a connection — ALPN routing, blobs, gossip, tickets — is managed code.
/// </para>
/// </remarks>
public sealed class Endpoint : IAsyncDisposable
{
    private readonly NativeEndpointHandle _handle;
    private readonly EndpointOptions _options;
    private readonly ILogger _logger;
    private int _closed;

    private Endpoint(NativeEndpointHandle handle, EndpointOptions options, SecretKey secretKey)
    {
        _handle = handle;
        _options = options;
        SecretKey = secretKey;
        _logger = options.LoggerFactory.CreateLogger<Endpoint>();
    }

    /// <summary>This endpoint's identity.</summary>
    public EndpointId EndpointId => SecretKey.PublicKey;

    /// <summary>The private key backing <see cref="EndpointId"/>.</summary>
    public SecretKey SecretKey { get; }

    /// <summary>The ALPN protocols this endpoint accepts connections for.</summary>
    public IReadOnlyList<string> Alpns => [.. _options.Alpns];

    /// <summary>Whether this endpoint accepts inbound connections at all.</summary>
    public bool IsListening => _options.Alpns.Count > 0;

    /// <summary>
    /// Everywhere this endpoint currently believes it can be reached: its relays and the direct
    /// addresses it knows about.
    /// </summary>
    /// <remarks>
    /// This changes as the endpoint learns about itself — a relay connection coming up, an
    /// address-discovery frame arriving — so a ticket taken at bind time and one taken a second
    /// later are not the same ticket.
    /// </remarks>
    public EndpointAddr Address
    {
        get
        {
            var encoded = NativeBuffer.Read(
                (buffer, capacity, needed) =>
                    _handle.Use(endpoint => NativeMethods.iroh_endpoint_addr(endpoint, buffer, capacity, needed)),
                "the endpoint's address");

            var reader = new PostcardReader(encoded);
            return EndpointAddr.Read(ref reader);
        }
    }

    /// <summary>A ticket carrying <see cref="Address"/>, to hand to whoever should dial this endpoint.</summary>
    public EndpointTicket Ticket => new(Address);

    /// <summary>Whether the endpoint has a relay path, and so is reachable from behind a NAT.</summary>
    public bool IsOnline => Address.RelayUrls.Length > 0;

    /// <summary>Binds an endpoint.</summary>
    /// <exception cref="IrohException">The endpoint could not be bound.</exception>
    public static async Task<Endpoint> BindAsync(
        EndpointOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new EndpointOptions();
        NativeTransport.EnsureUsable();

        var secretKey = options.SecretKey ?? SecretKey.Generate();
        var handle = await BindNativeAsync(options, secretKey, cancellationToken).ConfigureAwait(false);

        var endpoint = new Endpoint(handle, options, secretKey);
        endpoint._logger.LogInformation("Endpoint {EndpointId} bound.", endpoint.EndpointId);
        return endpoint;
    }

    /// <summary>Dials <paramref name="address"/> and negotiates <paramref name="alpn"/>.</summary>
    /// <exception cref="NoAddressesException">
    /// The address carries no way to reach the peer and nothing is configured to look one up.
    /// </exception>
    /// <exception cref="IrohConnectException">The peer could not be reached.</exception>
    public async Task<Connection> ConnectAsync(
        EndpointAddr address,
        string alpn,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentException.ThrowIfNullOrEmpty(alpn);
        ObjectDisposedException.ThrowIf(_closed != 0, this);

        if (!address.HasAddressingInformation && _options.AddressLookup == AddressLookup.None)
        {
            // Dialling an identity with nowhere to look it up cannot succeed. Upstream hangs
            // instead of saying so (n0-computer/iroh#3492).
            throw new NoAddressesException(address.EndpointId);
        }

        var encoded = Encode(address);
        var alpnBytes = Encoding.UTF8.GetBytes(alpn);

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.ConnectTimeout);

        ulong connection;
        try
        {
            connection = await NativeOperation.RunAsync(
                (callback, userData) => ConnectNative(_handle, encoded, alpnBytes, callback, userData),
                $"Connecting to {address.EndpointId.ToShortString()}",
                cancellationToken: timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The deadline expired rather than the caller giving up. That is a failed dial, and a
            // caller trying providers in turn needs to see it as one rather than as its own
            // cancellation.
            throw new IrohConnectException(
                $"Connecting to {address.EndpointId.ToShortString()} timed out after " +
                $"{_options.ConnectTimeout.TotalSeconds:0.#}s.");
        }

        return new Connection(new NativeConnectionHandle((nint)connection), ConnectionDirection.Outbound);
    }

    /// <summary>Dials an endpoint by identity alone, leaving address lookup to find it.</summary>
    public Task<Connection> ConnectAsync(
        EndpointId endpointId,
        string alpn,
        CancellationToken cancellationToken = default) =>
        ConnectAsync(new EndpointAddr(endpointId), alpn, cancellationToken);

    /// <summary>Accepts the next inbound connection.</summary>
    /// <exception cref="EndpointClosedException">The endpoint has been closed.</exception>
    public async ValueTask<Connection> AcceptAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_closed != 0, this);

        while (true)
        {
            var handle = await NativeOperation.RunAsync(
                (callback, userData) =>
                    _handle.Use(endpoint => NativeMethods.iroh_endpoint_accept(endpoint, callback, userData)),
                "Accepting a connection",
                cancellationToken: cancellationToken).ConfigureAwait(false);

            var connection = new Connection(
                new NativeConnectionHandle((nint)handle),
                ConnectionDirection.Inbound);

            // The peer has already proved its identity by this point, which is what makes the
            // decision worth anything. A refused peer never reaches a protocol handler.
            if (await IsAllowedAsync(connection, cancellationToken).ConfigureAwait(false))
            {
                return connection;
            }

            _logger.LogDebug("Refused a connection from {Endpoint}.", connection.RemoteEndpointId);
            await connection.DisposeAsync().ConfigureAwait(false);
        }
    }

    private async ValueTask<bool> IsAllowedAsync(Connection connection, CancellationToken cancellationToken)
    {
        if (_options.EndpointIdValidator is not { } validator)
        {
            return true;
        }

        try
        {
            return await validator
                .IsAllowedAsync(connection.RemoteEndpointId, connection.Direction, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A validator that throws is not a reason to let the peer in.
            _logger.LogWarning(ex, "The endpoint id validator faulted; refusing the connection.");
            return false;
        }
    }

    /// <summary>Waits until the endpoint has a relay path, so peers behind a NAT can reach it.</summary>
    /// <remarks>
    /// Binding deliberately does not wait for this: an endpoint is usable on the local network long
    /// before a relay connection is up, and waiting would make binding depend on the internet being
    /// reachable.
    /// </remarks>
    public async Task WaitOnlineAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_closed != 0, this);

        await NativeOperation.RunAsync(
            (callback, userData) =>
                _handle.Use(endpoint => NativeMethods.iroh_endpoint_online(endpoint, callback, userData)),
            "Waiting for a relay",
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Closes the endpoint and every connection on it.</summary>
    public async ValueTask CloseAsync()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }

        try
        {
            await NativeOperation.RunAsync(
                (callback, userData) =>
                    _handle.Use(endpoint => NativeMethods.iroh_endpoint_close(endpoint, callback, userData)),
                "Closing the endpoint").ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IrohException or ObjectDisposedException)
        {
            // Closing something that is already going away is not worth reporting to the caller
            // who asked for it to go away.
        }

        _handle.Dispose();
        _logger.LogInformation("Endpoint {EndpointId} closed.", EndpointId);
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => CloseAsync();

    /// <inheritdoc/>
    public override string ToString() => $"Endpoint({EndpointId.ToShortString()})";

    private static byte[] Encode(EndpointAddr address)
    {
        var writer = new PostcardWriter(64);
        address.Write(writer);
        return writer.ToArray();
    }

    private static void ConnectNative(
        NativeEndpointHandle handle,
        byte[] address,
        byte[] alpn,
        nint callback,
        nint userData)
    {
        // Connect copies both buffers before it returns, so pinning only has to last the call.
        var addressPin = GCHandle.Alloc(address, GCHandleType.Pinned);
        var alpnPin = GCHandle.Alloc(alpn, GCHandleType.Pinned);

        try
        {
            handle.Use(endpoint => NativeMethods.iroh_endpoint_connect(
                endpoint,
                addressPin.AddrOfPinnedObject(),
                (nuint)address.Length,
                alpnPin.AddrOfPinnedObject(),
                (nuint)alpn.Length,
                callback,
                userData));
        }
        finally
        {
            alpnPin.Free();
            addressPin.Free();
        }
    }

    private static async Task<NativeEndpointHandle> BindNativeAsync(
        EndpointOptions options,
        SecretKey secretKey,
        CancellationToken cancellationToken)
    {
        var secret = secretKey.ToBytes();
        var alpns = options.Alpns.Select(Encoding.UTF8.GetBytes).ToArray();
        var relayUrls = options.RelayUrls.Select(url => url.ToString()).ToArray();
        var bindAddresses = options.BindAddresses.Select(address => address.ToString()).ToArray();

        // Naming a relay is what makes the mode custom; otherwise whatever the caller chose stands.
        var relayMode = relayUrls.Length > 0 ? NativeRelayMode.Custom : (NativeRelayMode)options.RelayMode;

        var handle = await NativeOperation.RunAsync(
            (callback, userData) => BindNative(
                secret,
                alpns,
                relayMode,
                relayUrls,
                options.AddressLookup,
                bindAddresses,
                callback,
                userData),
            "Binding the endpoint",
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return new NativeEndpointHandle((nint)handle);
    }

    private static void BindNative(
        byte[] secretKey,
        byte[][] alpns,
        NativeRelayMode relayMode,
        string[] relayUrls,
        AddressLookup addressLookup,
        string[] bindAddresses,
        nint callback,
        nint userData)
    {
        using var relayStrings = new NativeStringArray(relayUrls);
        using var bindStrings = new NativeStringArray(bindAddresses);
        using var alpnBuffers = new NativeByteStrings(alpns);

        var secretPin = GCHandle.Alloc(secretKey, GCHandleType.Pinned);
        var options = new NativeEndpointOptions
        {
            SecretKey = secretPin.AddrOfPinnedObject(),
            Alpns = alpnBuffers.Pointer,
            AlpnCount = (nuint)alpns.Length,
            RelayMode = (uint)relayMode,
            RelayUrls = relayStrings.Pointer,
            RelayUrlCount = (nuint)relayUrls.Length,
            AddressLookup = (uint)addressLookup,
            BindAddrs = bindStrings.Pointer,
            BindAddrCount = (nuint)bindAddresses.Length,
        };

        var optionsPin = GCHandle.Alloc(options, GCHandleType.Pinned);

        try
        {
            // Bind copies everything it needs before it returns, so the pins only have to outlive
            // this call rather than the whole operation.
            NativeMethods.iroh_endpoint_bind(optionsPin.AddrOfPinnedObject(), callback, userData);
        }
        finally
        {
            optionsPin.Free();
            secretPin.Free();
        }
    }
}
