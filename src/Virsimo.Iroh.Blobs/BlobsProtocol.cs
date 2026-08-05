using System.Collections.Concurrent;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;
using Virsimo.Iroh.Net;
using Virsimo.Iroh.Net.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Blobs;

/// <summary>Where blobs live.</summary>
public interface IBlobStore
{
    /// <summary>Stores a blob and returns its hash.</summary>
    Hash Add(ReadOnlySpan<byte> data);

    /// <summary>Retrieves a blob, or returns false when it is not held here.</summary>
    bool TryGet(Hash hash, out ReadOnlyMemory<byte> data);

    /// <summary>Whether a blob is held here.</summary>
    bool Contains(Hash hash);
}

/// <summary>An in-memory blob store.</summary>
public sealed class MemoryBlobStore : IBlobStore
{
    private readonly ConcurrentDictionary<Hash, ReadOnlyMemory<byte>> _blobs = new();

    /// <summary>How many blobs are stored.</summary>
    public int Count => _blobs.Count;

    /// <inheritdoc/>
    public Hash Add(ReadOnlySpan<byte> data)
    {
        var hash = Hash.Of(data);
        _blobs[hash] = data.ToArray();
        return hash;
    }

    /// <inheritdoc/>
    public bool TryGet(Hash hash, out ReadOnlyMemory<byte> data) => _blobs.TryGetValue(hash, out data);

    /// <inheritdoc/>
    public bool Contains(Hash hash) => _blobs.ContainsKey(hash);
}

/// <summary>Serves blobs to peers that ask for them by hash.</summary>
/// <remarks>
/// The request is a hash; the response is a BLAKE3 verified stream, so the requester validates
/// every byte against the hash it asked for and never has to trust the provider.
/// </remarks>
public sealed class BlobsProtocol : IProtocolHandler
{
    /// <summary>The ALPN this protocol negotiates.</summary>
    public const string Alpn = "irohnet/blobs/0";

    private const byte RequestGet = 1;
    private const byte ResponseFound = 1;
    private const byte ResponseNotFound = 2;
    private const byte ResponseComplete = 3;

    private readonly IBlobStore _store;
    private readonly ILogger _logger;

    /// <summary>Creates a handler serving from <paramref name="store"/>.</summary>
    public BlobsProtocol(IBlobStore store, ILoggerFactory? loggerFactory = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        _store = store;
        _logger = (loggerFactory ?? NullLoggerFactory.Instance).CreateLogger<BlobsProtocol>();
    }

    /// <summary>The store this handler serves from.</summary>
    public IBlobStore Store => _store;

    /// <inheritdoc/>
    public async Task AcceptAsync(Connection connection, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(connection);

        await using var stream = await connection.AcceptStreamAsync(cancellationToken).ConfigureAwait(false);

        var header = new byte[2 + Hash.Size];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);

        if (header[0] != RequestGet)
        {
            throw new IrohProtocolException($"Unknown blob request type {header[0]}.");
        }

        var hash = new Hash(header.AsSpan(1, Hash.Size));
        var range = ChunkRange.All;

        if (header[^1] == 1)
        {
            var bounds = new byte[16];
            await stream.ReadExactlyAsync(bounds, cancellationToken).ConfigureAwait(false);
            range = new ChunkRange(
                System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bounds),
                System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(bounds.AsSpan(8)));
        }

        if (!_store.TryGet(hash, out var data))
        {
            _logger.LogDebug("{Peer} asked for {Hash}, which we do not have.", connection.RemoteEndpointId, hash);
            await stream.WriteAsync(new byte[] { ResponseNotFound }, cancellationToken).ConfigureAwait(false);
            stream.CompleteWrites();
            await WaitForCompletionAsync(stream, cancellationToken).ConfigureAwait(false);
            return;
        }

        await stream.WriteAsync(new byte[] { ResponseFound }, cancellationToken).ConfigureAwait(false);

        var encoded = range.IsAll
            ? VerifiedStream.Encode(data.Span)
            : VerifiedStream.EncodeRange(data.Span, range);

        await stream.WriteAsync(encoded, cancellationToken).ConfigureAwait(false);
        stream.CompleteWrites();

        // Wait for the requester to say it has everything. Returning as soon as the last write is
        // queued lets the router dispose the connection with packets still in flight, which the
        // requester sees as an abort rather than a finished transfer.
        await WaitForCompletionAsync(stream, cancellationToken).ConfigureAwait(false);

        _logger.LogDebug("Served {Bytes} bytes of {Hash} to {Peer}.", data.Length, hash, connection.RemoteEndpointId);
    }

    /// <summary>
    /// Waits for the requester to close its side of the stream, which it does once it has the
    /// whole blob.
    /// </summary>
    private static async Task WaitForCompletionAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            var acknowledgement = new byte[1];
            while (await stream.ReadAsync(acknowledgement, cancellationToken).ConfigureAwait(false) > 0)
            {
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // The requester going away mid-transfer is normal and not worth surfacing.
        }
    }

    /// <summary>
    /// Fetches a blob over an existing connection, verifying it against <paramref name="hash"/>.
    /// </summary>
    public static async Task<byte[]> GetAsync(
        Connection connection,
        Hash hash,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

        var result = await GetRangeAsync(connection, hash, ChunkRange.All, cancellationToken)
            .ConfigureAwait(false);

        return result.Data;
    }

    /// <summary>
    /// Fetches part of a blob, verified against <paramref name="hash"/> just as a whole blob is.
    /// </summary>
    public static async Task<VerifiedRange> GetRangeAsync(
        Connection connection,
        Hash hash,
        ChunkRange range,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

        await using var stream = await connection.OpenBidirectionalStreamAsync(cancellationToken)
            .ConfigureAwait(false);

        var request = new byte[2 + Hash.Size + (range.IsAll ? 0 : 16)];
        request[0] = RequestGet;
        hash.Span.CopyTo(request.AsSpan(1));
        request[1 + Hash.Size] = (byte)(range.IsAll ? 0 : 1);

        if (!range.IsAll)
        {
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(
                request.AsSpan(2 + Hash.Size), range.Start);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(
                request.AsSpan(10 + Hash.Size), range.End);
        }

        // The send side stays open until the blob has been received, so the provider knows when it
        // is safe to close.
        await stream.WriteAsync(request, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        var status = new byte[1];
        await stream.ReadExactlyAsync(status, cancellationToken).ConfigureAwait(false);

        if (status[0] == ResponseNotFound)
        {
            stream.CompleteWrites();
            throw new BlobNotFoundException(hash, connection.RemoteEndpointId);
        }

        if (status[0] != ResponseFound)
        {
            stream.CompleteWrites();
            throw new IrohProtocolException($"Unexpected blob response status {status[0]}.");
        }

        var blob = await VerifiedStream.DecodeRangeAsync(stream, hash, range, cancellationToken)
            .ConfigureAwait(false);

        await stream.WriteAsync(new byte[] { ResponseComplete }, cancellationToken).ConfigureAwait(false);
        stream.CompleteWrites();

        return blob;
    }

    /// <summary>Dials <paramref name="address"/> and fetches one blob.</summary>
    public static async Task<byte[]> GetAsync(
        Endpoint endpoint,
        EndpointAddr address,
        Hash hash,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(endpoint);

        await using var connection = await endpoint.ConnectAsync(address, Alpn, cancellationToken)
            .ConfigureAwait(false);

        return await GetAsync(connection, hash, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>The provider does not have the requested blob.</summary>
public sealed class BlobNotFoundException : IrohException
{
    /// <summary>Creates the exception.</summary>
    public BlobNotFoundException(Hash hash, EndpointId provider)
        : base($"{provider.ToShortString()} does not have blob {hash}.")
    {
        Hash = hash;
        Provider = provider;
    }

    /// <summary>The blob that was requested.</summary>
    public Hash Hash { get; }

    /// <summary>The endpoint that was asked.</summary>
    public EndpointId Provider { get; }
}

/// <summary>How the bytes behind a hash should be interpreted.</summary>
public enum BlobFormat
{
    /// <summary>A blob of bytes with no further structure.</summary>
    Raw = 0,

    /// <summary>A sequence of hashes naming further blobs.</summary>
    HashSeq = 1,
}

/// <summary>
/// A ticket carrying everything needed to fetch one blob: where the provider is, and what to ask
/// for.
/// </summary>
/// <remarks>
/// The body keeps iroh's original layout, in which the address is a relay and a set of socket
/// addresses rather than the transport-address set an <see cref="EndpointTicket"/> carries. That
/// shape is frozen into the encoding, so a blob ticket cannot advertise a custom transport.
/// </remarks>
public sealed class BlobTicket : Ticket
{
    /// <summary>The prefix used by blob tickets.</summary>
    public const string TicketKind = "blob";

    /// <summary>Creates a ticket.</summary>
    public BlobTicket(EndpointAddr address, Hash hash, BlobFormat format = BlobFormat.Raw)
    {
        ArgumentNullException.ThrowIfNull(address);
        Address = address;
        Hash = hash;
        Format = format;
    }

    /// <summary>Where to fetch the blob from.</summary>
    public EndpointAddr Address { get; }

    /// <summary>The blob to fetch.</summary>
    public Hash Hash { get; }

    /// <summary>How to interpret what the hash names.</summary>
    public BlobFormat Format { get; }

    /// <inheritdoc/>
    public override string Kind => TicketKind;

    /// <inheritdoc/>
    public override byte[] EncodeBytes()
    {
        var writer = new PostcardWriter(96);
        writer.WriteVariant(0);
        writer.WriteEndpointId(Address.EndpointId);

        var relayUrl = Address.RelayUrl;
        if (writer.WriteOption(relayUrl is not null))
        {
            writer.WriteString(relayUrl!.ToString());
        }

        // The direct addresses are a `BTreeSet<SocketAddr>` upstream, and `EndpointAddr` already
        // holds its transport addresses in that order, so filtering preserves it.
        var direct = Address.DirectAddresses;
        writer.WriteLength(direct.Length);
        foreach (var address in direct)
        {
            writer.WriteSocketAddress(address);
        }

        writer.WriteVariant((uint)Format);
        writer.WriteRawBytes(Hash.Span);
        return writer.ToArray();
    }

    /// <summary>Parses a blob ticket.</summary>
    public static BlobTicket Parse(string ticket)
    {
        var body = DecodeString(ticket, TicketKind);

        try
        {
            var reader = new PostcardReader(body);

            var variant = reader.ReadVariant();
            if (variant != 0)
            {
                throw new FormatException($"Unsupported blob ticket variant {variant}.");
            }

            var endpointId = reader.ReadEndpointId();

            RelayUrl? relayUrl = null;
            if (reader.ReadOption())
            {
                var relayText = reader.ReadString();
                if (!RelayUrl.TryParse(relayText, out relayUrl))
                {
                    throw new FormatException($"Ticket carries an invalid relay url '{relayText}'.");
                }
            }

            var count = reader.ReadLength();
            var addresses = new List<System.Net.IPEndPoint>(Math.Min(count, 64));
            for (var i = 0; i < count; i++)
            {
                addresses.Add(reader.ReadSocketAddress());
            }

            var format = reader.ReadVariant() switch
            {
                0 => BlobFormat.Raw,
                1 => BlobFormat.HashSeq,
                var other => throw new FormatException($"Unknown blob format {other}."),
            };

            var hash = new Hash(reader.ReadRawBytes(Hash.Size));
            reader.EnsureFullyConsumed();

            return new BlobTicket(new EndpointAddr(endpointId, addresses, relayUrl), hash, format);
        }
        catch (Exception ex) when (ex is IrohProtocolException or ArgumentException)
        {
            throw new FormatException("Ticket body is malformed.", ex);
        }
    }

    /// <summary>Parses a blob ticket, returning false instead of throwing.</summary>
    public static bool TryParse(string? ticket, out BlobTicket? blobTicket)
    {
        blobTicket = null;
        if (string.IsNullOrEmpty(ticket))
        {
            return false;
        }

        try
        {
            blobTicket = Parse(ticket);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
