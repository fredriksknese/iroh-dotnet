using System.Collections.Concurrent;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;
using Virsimo.Iroh.Blobs.Protocol;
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
/// <para>
/// The exchange is iroh's. A requester opens a stream, writes a <see cref="BlobsGetRequest"/> and
/// closes its send side — the request has no length prefix, it simply runs to the end of the stream.
/// The provider answers with one bao response per blob the request selects something from, each an
/// 8-byte little-endian length followed by the tree walk, and then closes its own side.
/// </para>
/// <para>
/// There is no "not found" message. A provider that cannot serve a blob ends the stream where that
/// blob's length header would have been, which is what a requester reads as an absence.
/// </para>
/// <para>
/// Everything is verified against the hash that was asked for, so a requester never has to trust a
/// provider — which is what lets one blob be fetched from several of them at once.
/// </para>
/// </remarks>
public sealed class BlobsProtocol : IProtocolHandler
{
    /// <summary>The ALPN this protocol negotiates.</summary>
    public const string Alpn = "/iroh-bytes/4";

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

        var request = BlobsGetRequest.Decode(
            await ReadRequestAsync(stream, cancellationToken).ConfigureAwait(false));

        HashSeq? sequence = null;
        var served = 0;

        foreach (var (offset, ranges) in request.Ranges.NonEmpty())
        {
            if (!TryResolve(request.Hash, offset, ref sequence, out var hash))
            {
                break;
            }

            if (!_store.TryGet(hash, out var data))
            {
                _logger.LogDebug("{Peer} asked for {Hash}, which we do not have.", connection.RemoteEndpointId, hash);
                break;
            }

            await stream.WriteAsync(VerifiedStream.Encode(data.Span, ranges), cancellationToken)
                .ConfigureAwait(false);

            served++;
        }

        // Ending the stream is the whole of the "that is all" signal, and it is also what tells a
        // requester that a blob is missing, so it has to happen on every path out of here.
        stream.CompleteWrites();

        _logger.LogDebug("Served {Count} blobs under {Hash} to {Peer}.", served, request.Hash, connection.RemoteEndpointId);
    }

    /// <summary>
    /// Finds the hash a request offset names: zero is the request's own hash, and anything beyond
    /// that is an entry in the hash sequence that hash stands for.
    /// </summary>
    /// <remarks>
    /// Like iroh, this assumes a hash sequence small enough to hold in memory and complete enough to
    /// index — a request for a child of a sequence we only hold part of stops the response early
    /// rather than serving the wrong blob.
    /// </remarks>
    private bool TryResolve(Hash root, ulong offset, ref HashSeq? sequence, out Hash hash)
    {
        if (offset == 0)
        {
            hash = root;
            return true;
        }

        if (sequence is null)
        {
            if (!_store.TryGet(root, out var raw) || !HashSeq.TryDecode(raw.Span, out sequence))
            {
                hash = default;
                return false;
            }
        }

        if (offset - 1 >= (ulong)sequence!.Count)
        {
            hash = default;
            return false;
        }

        hash = sequence[(int)(offset - 1)];
        return true;
    }

    /// <summary>Reads a request, which runs to the end of the requester's half of the stream.</summary>
    private static async Task<byte[]> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var window = new byte[4096];

        while (true)
        {
            var read = await stream.ReadAsync(window, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            if (buffer.Length + read > BlobsGetRequest.MaxMessageSize)
            {
                throw new IrohProtocolException(
                    $"A blob request longer than {BlobsGetRequest.MaxMessageSize} bytes is too large.");
            }

            buffer.Write(window, 0, read);
        }

        return buffer.ToArray();
    }

    /// <summary>
    /// Fetches a blob over an existing connection, verifying it against <paramref name="hash"/>.
    /// </summary>
    public static async Task<byte[]> GetAsync(
        Connection connection,
        Hash hash,
        CancellationToken cancellationToken = default)
    {
        var blobs = await GetAsync(connection, BlobsGetRequest.Blob(hash), cancellationToken)
            .ConfigureAwait(false);

        return blobs[0];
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
        var blobs = await GetAsync(
                connection,
                BlobsGetRequest.Range(hash, range.ToChunkRanges()),
                cancellationToken)
            .ConfigureAwait(false);

        return new VerifiedRange(blobs[0], blobs[0].Length, range);
    }

    /// <summary>
    /// Sends <paramref name="request"/> and reads the response, one buffer per blob the request
    /// selects something from, in the order the request names them.
    /// </summary>
    /// <remarks>
    /// A buffer is always the full length of its blob; for a partial request only the selected parts
    /// are filled in, and the rest is zero.
    /// </remarks>
    /// <exception cref="BlobNotFoundException">The provider stopped before sending a blob.</exception>
    public static async Task<IReadOnlyList<byte[]>> GetAsync(
        Connection connection,
        BlobsGetRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(request);

        await using var stream = await connection.OpenBidirectionalStreamAsync(cancellationToken)
            .ConfigureAwait(false);

        // The provider reads the request to the end of the stream, so the send side closes now
        // rather than when the transfer is done. There is nothing left to say from this side.
        await stream.WriteAsync(request.Encode(), cancellationToken).ConfigureAwait(false);
        stream.CompleteWrites();

        var blobs = new List<byte[]>();
        HashSeq? sequence = null;

        foreach (var (offset, ranges) in request.Ranges.NonEmpty())
        {
            Hash hash;

            if (offset == 0)
            {
                hash = request.Hash;
            }
            else
            {
                sequence ??= blobs.Count > 0
                    ? HashSeq.Decode(blobs[0])
                    : throw new IrohProtocolException(
                        "A request for the children of a hash sequence has to ask for the sequence itself too.");

                if (offset - 1 >= (ulong)sequence.Count)
                {
                    break;
                }

                hash = sequence[(int)(offset - 1)];
            }

            var length = await VerifiedStream.ReadLengthAsync(stream, cancellationToken).ConfigureAwait(false);
            if (length is null)
            {
                throw new BlobNotFoundException(hash, connection.RemoteEndpointId);
            }

            blobs.Add(await VerifiedStream
                .DecodeBodyAsync(stream, hash, length.Value, ranges, cancellationToken)
                .ConfigureAwait(false));
        }

        // The response ends where the request said it would. Anything after it means the two sides
        // disagree about the format, which is worth saying out loud rather than discarding.
        var trailing = new byte[1];
        if (await stream.ReadAsync(trailing, cancellationToken).ConfigureAwait(false) > 0)
        {
            throw new IrohProtocolException("The provider sent more than the request asked for.");
        }

        return blobs;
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
