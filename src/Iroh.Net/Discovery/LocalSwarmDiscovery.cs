using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Iroh.Base;
using Iroh.Base.Coding;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Iroh.Net.Discovery;

/// <summary>
/// Finds peers on the same local network by multicasting signed announcements.
/// </summary>
/// <remarks>
/// <para>
/// Announcements are sent on every suitable interface rather than only the default one
/// (n0-computer/iroh#3533), carry the announcing endpoint's relay url so a listener learns both
/// how to reach it directly and how to reach it when it moves (n0-computer/iroh#3682), and stop
/// for real when the provider is disposed (n0-computer/iroh#3945).
/// </para>
/// <para>
/// Every announcement is signed by the announcing endpoint, so nobody on the LAN can claim to be
/// someone else. Records expire, so a peer that goes away stops being resolvable.
/// </para>
/// </remarks>
public sealed class LocalSwarmDiscovery : IDiscovery, IAsyncDisposable
{
    private const int DefaultPort = 45879;

    private static ReadOnlySpan<byte> Magic => "iroh-dotnet-lan/1"u8;

    private readonly SecretKey _secretKey;
    private readonly LocalSwarmDiscoveryOptions _options;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<EndpointId, (EndpointAddr Address, DateTimeOffset SeenAt)> _peers = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly List<Socket> _sockets = [];
    private readonly IPAddress _group;
    private EndpointAddr? _published;
    private int _disposed;

    /// <summary>Starts listening for, and later announcing, peers on the local network.</summary>
    public LocalSwarmDiscovery(SecretKey secretKey, LocalSwarmDiscoveryOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);

        _secretKey = secretKey;
        _options = options ?? new LocalSwarmDiscoveryOptions();
        _logger = _options.LoggerFactory.CreateLogger<LocalSwarmDiscovery>();
        _group = IPAddress.Parse(_options.MulticastGroup);

        foreach (var socket in BindSockets())
        {
            _sockets.Add(socket);
            _ = Task.Run(() => ReceiveLoopAsync(socket, _shutdown.Token));
        }

        _ = Task.Run(() => AnnounceLoopAsync(_shutdown.Token));
    }

    /// <inheritdoc/>
    public string Name => "local-swarm";

    /// <summary>How many live peers this provider currently knows about.</summary>
    public int KnownPeers => _peers.Count;

    /// <inheritdoc/>
    public async IAsyncEnumerable<EndpointAddr> ResolveAsync(
        EndpointId endpointId,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Expire();

        if (_peers.TryGetValue(endpointId, out var entry))
        {
            yield return entry.Address;
        }

        await Task.CompletedTask.ConfigureAwait(false);
    }

    /// <inheritdoc/>
    public ValueTask PublishAsync(EndpointAddr address, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(address);

        // Never announce a record with nothing in it: a listener that acts on one learns an
        // identity it cannot dial (n0-computer/iroh#3810).
        _published = address.HasAddressingInformation ? address : null;
        return ValueTask.CompletedTask;
    }

    private IEnumerable<Socket> BindSockets()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                !nic.SupportsMulticast)
            {
                continue;
            }

            var properties = nic.GetIPProperties().GetIPv4Properties();
            if (properties is null)
            {
                continue;
            }

            Socket socket;
            try
            {
                socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                socket.Bind(new IPEndPoint(IPAddress.Any, _options.Port));
                socket.SetSocketOption(
                    SocketOptionLevel.IP,
                    SocketOptionName.AddMembership,
                    new MulticastOption(_group, properties.Index));
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface,
                    IPAddress.HostToNetworkOrder(properties.Index));
            }
            catch (SocketException ex)
            {
                _logger.LogDebug(ex, "Could not join the discovery group on {Interface}.", nic.Name);
                continue;
            }

            yield return socket;
        }
    }

    private async Task AnnounceLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (_published is { } address)
                {
                    var announcement = Encode(address);
                    var destination = new IPEndPoint(_group, _options.Port);

                    foreach (var socket in _sockets)
                    {
                        try
                        {
                            await socket.SendToAsync(announcement, SocketFlags.None, destination, cancellationToken)
                                .ConfigureAwait(false);
                        }
                        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
                        {
                        }
                    }
                }

                await Task.Delay(_options.AnnounceInterval, _options.TimeProvider, cancellationToken)
                    .ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task ReceiveLoopAsync(Socket socket, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        var from = new IPEndPoint(IPAddress.Any, 0);

        while (!cancellationToken.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, from, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                continue;
            }

            if (TryDecode(buffer.AsSpan(0, result.ReceivedBytes), out var address) &&
                address.EndpointId != _secretKey.PublicKey)
            {
                _peers[address.EndpointId] = (address, _options.TimeProvider.GetUtcNow());
            }
        }
    }

    private void Expire()
    {
        var cutoff = _options.TimeProvider.GetUtcNow() - _options.PeerLifetime;
        foreach (var (endpointId, entry) in _peers)
        {
            if (entry.SeenAt < cutoff)
            {
                _peers.TryRemove(endpointId, out _);
            }
        }
    }

    private byte[] Encode(EndpointAddr address)
    {
        var body = new BufferWriter(128);
        body.WriteEndpointId(address.EndpointId);
        body.WriteVarInt((ulong)address.DirectAddresses.Length);
        foreach (var direct in address.DirectAddresses)
        {
            body.WriteIPEndPoint(direct);
        }

        body.WriteString(address.RelayUrl?.ToString() ?? string.Empty);

        var writer = new BufferWriter(body.Length + 96);
        writer.WriteBytes(Magic);
        writer.WriteByteString(body.WrittenSpan);
        writer.WriteByteString(_secretKey.Sign(body.WrittenSpan));
        return writer.ToArray();
    }

    private static bool TryDecode(ReadOnlySpan<byte> datagram, out EndpointAddr address)
    {
        address = null!;

        if (datagram.Length < Magic.Length || !datagram[..Magic.Length].SequenceEqual(Magic))
        {
            return false;
        }

        try
        {
            var reader = new BufferReader(datagram[Magic.Length..]);
            var body = reader.ReadByteString();
            var signature = reader.ReadByteString();

            var bodyReader = new BufferReader(body);
            var endpointId = bodyReader.ReadEndpointId();

            if (!Ed25519SignatureScheme.Instance.Verify(endpointId.Span, body, signature))
            {
                return false;
            }

            var count = bodyReader.ReadVarInt();
            if (count > 32)
            {
                return false;
            }

            var direct = new List<IPEndPoint>((int)count);
            for (ulong i = 0; i < count; i++)
            {
                direct.Add(bodyReader.ReadIPEndPoint());
            }

            var relayText = bodyReader.ReadString();
            RelayUrl? relayUrl = null;
            if (relayText.Length > 0 && !RelayUrl.TryParse(relayText, out relayUrl))
            {
                return false;
            }

            address = new EndpointAddr(endpointId, direct, relayUrl);
            return address.HasAddressingInformation;
        }
        catch (IrohProtocolException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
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

        foreach (var socket in _sockets)
        {
            socket.Dispose();
        }

        _sockets.Clear();
        _peers.Clear();
        _shutdown.Dispose();
    }
}

/// <summary>Configuration for <see cref="LocalSwarmDiscovery"/>.</summary>
public sealed class LocalSwarmDiscoveryOptions
{
    /// <summary>The IPv4 multicast group announcements are sent to.</summary>
    public string MulticastGroup { get; set; } = "239.255.72.9";

    /// <summary>The UDP port announcements use.</summary>
    public int Port { get; set; } = 45879;

    /// <summary>How often this endpoint announces itself.</summary>
    public TimeSpan AnnounceInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>How long a peer stays resolvable after its last announcement.</summary>
    public TimeSpan PeerLifetime { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The clock, injectable for tests.</summary>
    public TimeProvider TimeProvider { get; set; } = TimeProvider.System;

    /// <summary>Where the provider logs.</summary>
    public ILoggerFactory LoggerFactory { get; set; } = NullLoggerFactory.Instance;
}
