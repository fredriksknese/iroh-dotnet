using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Blobs.Protocol;

/// <summary>The kinds of request a blobs provider understands.</summary>
/// <remarks>
/// The numbering is iroh's, gaps included: slots 2 to 7 are reserved upstream so that the two
/// request types added after them keep the numbers they already had.
/// </remarks>
public enum BlobsRequestType
{
    /// <summary>Fetch a blob, or a sequence of blobs.</summary>
    Get = 0,

    /// <summary>Watch what a provider holds of a blob.</summary>
    Observe = 1,

    /// <summary>Send a blob to the provider, which it may well refuse.</summary>
    Push = 8,

    /// <summary>Fetch several blobs from one provider without a sequence to name them.</summary>
    GetMany = 9,
}

/// <summary>
/// A request for a blob, or for parts of one.
/// </summary>
/// <remarks>
/// <para>
/// This is iroh's <c>GetRequest</c>: a hash and a selection of which chunks of it to send. When the
/// hash names a sequence of hashes rather than bytes, the selection says something about each blob
/// in that sequence.
/// </para>
/// <para>
/// A request is written as one byte of request type followed by the postcard body, and the body
/// runs to the end of the stream — there is no length prefix, because the request is the only thing
/// the requester sends before it starts reading.
/// </para>
/// </remarks>
public sealed record BlobsGetRequest(Hash Hash, ChunkRangesSeq Ranges)
{
    /// <summary>Largest request this build will accept.</summary>
    public const int MaxMessageSize = 1024 * 1024;

    /// <summary>Requests the whole of a single blob.</summary>
    public static BlobsGetRequest Blob(Hash hash) => new(hash, ChunkRangesSeq.Root);

    /// <summary>Requests a sequence and every blob in it.</summary>
    public static BlobsGetRequest All(Hash hash) => new(hash, ChunkRangesSeq.All);

    /// <summary>Requests part of a single blob.</summary>
    public static BlobsGetRequest Range(Hash hash, ChunkRanges ranges) =>
        new(hash, ChunkRangesSeq.ForBlob(ranges));

    /// <summary>Encodes the request, type byte included.</summary>
    public byte[] Encode()
    {
        var writer = new PostcardWriter(64);
        writer.WriteVariant((uint)BlobsRequestType.Get);
        writer.WriteRawBytes(Hash.Span);
        Ranges.Write(writer);
        return writer.ToArray();
    }

    /// <summary>Decodes a request, type byte included.</summary>
    /// <exception cref="IrohProtocolException">The request is malformed or of a kind not served.</exception>
    public static BlobsGetRequest Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length > MaxMessageSize)
        {
            throw new IrohProtocolException($"A blob request of {bytes.Length} bytes is too large.");
        }

        var reader = new PostcardReader(bytes);

        var type = reader.ReadVariant();
        if (type != (uint)BlobsRequestType.Get)
        {
            throw new IrohProtocolException(
                Enum.IsDefined(typeof(BlobsRequestType), (int)type)
                    ? $"A {(BlobsRequestType)type} request is not served."
                    : $"Unknown blob request type {type}.");
        }

        var hash = new Hash(reader.ReadRawBytes(Hash.Size));
        var ranges = ChunkRangesSeq.Read(ref reader);
        reader.EnsureFullyConsumed();

        return new BlobsGetRequest(hash, ranges);
    }
}
