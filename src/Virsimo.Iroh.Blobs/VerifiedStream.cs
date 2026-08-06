using System.Buffers.Binary;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Blobs.Protocol;

namespace Virsimo.Iroh.Blobs;

/// <summary>
/// bao verified streaming, the mechanism that makes content addressing useful over a network: a
/// receiver that knows only the hash can verify every byte as it arrives, and stops at the first one
/// that does not belong.
/// </summary>
/// <remarks>
/// <para>
/// A response is an 8-byte little-endian length followed by a pre-order walk of the BLAKE3 tree, in
/// which an internal node is the two 32-byte chaining values of its children and a leaf is the bytes
/// themselves. Subtrees that were not asked for are left out entirely: the node above already
/// commits to their hashes, so skipping them costs nothing in verifiability.
/// </para>
/// <para>
/// The tree is not BLAKE3's own. iroh groups <see cref="BlockChunks"/> chunks into one leaf —
/// <c>BlockSize::from_chunk_log(4)</c>, so 16 KiB — and keeps chaining values only down to that
/// granularity. A node that covers a whole chunk group and was asked for in full is therefore sent
/// as a run of bytes with no node above it, and verifying it means hashing 16 KiB as a subtree.
/// A node that was asked for only in part is still split, all the way down to single chunks, because
/// the alternative would be sending a chunk group to deliver a kilobyte.
/// </para>
/// <para>
/// Verification is what matters. Each node is checked against the hash its parent promised before
/// its children are read, so a corrupted or malicious byte is rejected rather than handed to the
/// caller and retracted. The tests tamper with a byte in the middle of a multi-chunk blob to prove
/// exactly that.
/// </para>
/// </remarks>
public static class VerifiedStream
{
    /// <summary>Chunks per tree leaf, as the power of two iroh names the block size by.</summary>
    public const int BlockLog = 4;

    /// <summary>Chunks per tree leaf.</summary>
    public const int BlockChunks = 1 << BlockLog;

    /// <summary>Bytes per tree leaf.</summary>
    public const int BlockBytes = BlockChunks * Blake3.ChunkSize;

    /// <summary>Bytes in an internal node: two chaining values.</summary>
    private const int NodeSize = 2 * Blake3.HashSize;

    /// <summary>
    /// Largest blob this implementation will accept from a peer.
    /// </summary>
    /// <remarks>
    /// A response is decoded into one buffer, so the ceiling is what a single array holds rather
    /// than anything about the format. Checking it against the length header means a peer claiming
    /// a preposterous size is a protocol error rather than an allocation failure.
    /// </remarks>
    public static int MaxLength => Array.MaxLength;

    /// <summary>Encodes the whole of <paramref name="data"/>.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> data) => Encode(data, ChunkRanges.All);

    /// <summary>
    /// Encodes only the part of <paramref name="data"/> covering <paramref name="range"/>, plus the
    /// tree nodes needed to verify it against the root hash.
    /// </summary>
    public static byte[] EncodeRange(ReadOnlySpan<byte> data, ChunkRange range) =>
        Encode(data, range.ToChunkRanges());

    /// <summary>
    /// Encodes the parts of <paramref name="data"/> that <paramref name="ranges"/> selects, plus the
    /// tree nodes needed to verify them against the root hash.
    /// </summary>
    public static byte[] Encode(ReadOnlySpan<byte> data, ChunkRanges ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);

        using var buffer = new MemoryStream();

        Span<byte> length = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(length, (ulong)data.Length);
        buffer.Write(length);

        EncodeNode(buffer, data, chunkIndex: 0, isRoot: true, ranges.TruncateTo(data.Length));
        return buffer.ToArray();
    }

    /// <returns>The chaining value of the subtree, which its parent commits to.</returns>
    private static byte[] EncodeNode(
        MemoryStream output,
        ReadOnlySpan<byte> data,
        ulong chunkIndex,
        bool isRoot,
        ChunkRanges query)
    {
        // Nothing here was asked for. The node above still commits to this subtree's hash, so it has
        // to be computed even though not a byte of it goes on the wire.
        if (query.IsEmpty)
        {
            return Blake3.SubtreeHash(data, chunkIndex, isRoot);
        }

        var leftChunks = data.Length > Blake3.ChunkSize ? Blake3.LeftChunkCount(data.Length) : 0;

        // A single chunk, or a fully selected subtree no larger than a chunk group: the outboard
        // holds no nodes below this point, so neither does the response.
        if (leftChunks == 0 || (query.IsAll && leftChunks < BlockChunks))
        {
            output.Write(data);
            return Blake3.SubtreeHash(data, chunkIndex, isRoot);
        }

        var split = (int)(leftChunks * Blake3.ChunkSize);
        var (left, right) = query.SplitAt(chunkIndex, chunkIndex + leftChunks);

        // The pair belongs in front of the subtrees it commits to, but is only known once they have
        // been walked, so leave room and come back for it.
        var reserved = output.Position;
        output.Write(stackalloc byte[NodeSize]);

        var leftCv = EncodeNode(output, data[..split], chunkIndex, isRoot: false, left);
        var rightCv = EncodeNode(output, data[split..], chunkIndex + leftChunks, isRoot: false, right);

        var end = output.Position;
        output.Position = reserved;
        output.Write(leftCv);
        output.Write(rightCv);
        output.Position = end;

        return Blake3.ParentHash(leftCv, rightCv, isRoot);
    }

    /// <summary>
    /// Reads a length header, or returns null if the stream ended before one arrived.
    /// </summary>
    /// <remarks>
    /// A provider with nothing to send says so by ending the stream rather than by sending a
    /// message, so the two cases are told apart here rather than by a failed read further down.
    /// </remarks>
    /// <exception cref="IrohProtocolException">
    /// The header was cut short, or announces a blob larger than <see cref="MaxLength"/>.
    /// </exception>
    public static async Task<long?> ReadLengthAsync(Stream input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        var header = new byte[8];
        var read = await input.ReadAsync(header, cancellationToken).ConfigureAwait(false);

        if (read == 0)
        {
            return null;
        }

        await ReadExactlyAsync(input, header.AsMemory(read), cancellationToken).ConfigureAwait(false);
        var length = (long)BinaryPrimitives.ReadUInt64LittleEndian(header);

        if (length < 0 || length > MaxLength)
        {
            throw new IrohProtocolException($"A blob of {length} bytes is out of range.");
        }

        return length;
    }

    /// <summary>Reads a whole blob, checking every node against <paramref name="expected"/>.</summary>
    /// <exception cref="IrohProtocolException">
    /// The stream is truncated, oversized, or does not hash to the expected value.
    /// </exception>
    public static Task<byte[]> DecodeAsync(
        Stream input,
        Hash expected,
        CancellationToken cancellationToken = default) =>
        DecodeAsync(input, expected, ChunkRanges.All, cancellationToken);

    /// <summary>Reads a partial response produced by <see cref="EncodeRange"/>.</summary>
    public static async Task<VerifiedRange> DecodeRangeAsync(
        Stream input,
        Hash expected,
        ChunkRange range,
        CancellationToken cancellationToken = default)
    {
        var data = await DecodeAsync(input, expected, range.ToChunkRanges(), cancellationToken)
            .ConfigureAwait(false);

        return new VerifiedRange(data, data.Length, range);
    }

    /// <summary>
    /// Reads a response covering <paramref name="ranges"/>, verified against
    /// <paramref name="expected"/>.
    /// </summary>
    /// <returns>
    /// A buffer the length of the whole blob, in which only the selected parts have been written and
    /// verified. Bytes outside them are zero.
    /// </returns>
    public static async Task<byte[]> DecodeAsync(
        Stream input,
        Hash expected,
        ChunkRanges ranges,
        CancellationToken cancellationToken = default)
    {
        var length = await ReadLengthAsync(input, cancellationToken).ConfigureAwait(false)
            ?? throw new IrohProtocolException("The stream ended where a blob was expected.");

        return await DecodeBodyAsync(input, expected, length, ranges, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads a response whose length header has already been taken off the stream.</summary>
    /// <inheritdoc cref="DecodeAsync(Stream, Hash, ChunkRanges, CancellationToken)" path="/returns"/>
    public static async Task<byte[]> DecodeBodyAsync(
        Stream input,
        Hash expected,
        long length,
        ChunkRanges ranges,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(ranges);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, (long)MaxLength);

        var data = new byte[length];

        await DecodeNodeAsync(
                input,
                data,
                offset: 0,
                length: (int)length,
                expected.Span.ToArray(),
                chunkIndex: 0,
                isRoot: true,
                ranges.TruncateTo(length),
                cancellationToken)
            .ConfigureAwait(false);

        return data;
    }

    private static async Task DecodeNodeAsync(
        Stream input,
        byte[] destination,
        int offset,
        int length,
        byte[] expected,
        ulong chunkIndex,
        bool isRoot,
        ChunkRanges query,
        CancellationToken cancellationToken)
    {
        // Mirrors the encoder exactly. The size of this subtree comes from the recursion rather than
        // from the offset: offset 0 is the start of the root, of its left child, of that node's left
        // child, and so on, so deriving it here would verify the wrong shape.
        if (query.IsEmpty)
        {
            return;
        }

        var leftChunks = length > Blake3.ChunkSize ? Blake3.LeftChunkCount(length) : 0;

        if (leftChunks == 0 || (query.IsAll && leftChunks < BlockChunks))
        {
            var region = destination.AsMemory(offset, length);
            await ReadExactlyAsync(input, region, cancellationToken).ConfigureAwait(false);

            if (!Blake3.SubtreeHash(region.Span, chunkIndex, isRoot).AsSpan().SequenceEqual(expected))
            {
                throw new IrohProtocolException(
                    $"Verification failed at byte {offset}: the data does not match the hash it was requested by.");
            }

            return;
        }

        var children = new byte[NodeSize];
        await ReadExactlyAsync(input, children, cancellationToken).ConfigureAwait(false);

        var parent = Blake3.ParentHash(children.AsSpan(0, Blake3.HashSize), children.AsSpan(Blake3.HashSize), isRoot);
        if (!parent.AsSpan().SequenceEqual(expected))
        {
            throw new IrohProtocolException(
                $"Verification failed at byte {offset}: a tree node does not match its parent.");
        }

        var split = (int)(leftChunks * Blake3.ChunkSize);
        var (left, right) = query.SplitAt(chunkIndex, chunkIndex + leftChunks);

        await DecodeNodeAsync(
                input,
                destination,
                offset,
                split,
                children[..Blake3.HashSize],
                chunkIndex,
                isRoot: false,
                left,
                cancellationToken)
            .ConfigureAwait(false);

        await DecodeNodeAsync(
                input,
                destination,
                offset + split,
                length - split,
                children[Blake3.HashSize..],
                chunkIndex + leftChunks,
                isRoot: false,
                right,
                cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task ReadExactlyAsync(
        Stream input,
        Memory<byte> destination,
        CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < destination.Length)
        {
            var got = await input.ReadAsync(destination[read..], cancellationToken).ConfigureAwait(false);
            if (got == 0)
            {
                throw new IrohProtocolException(
                    $"The stream ended after {read} of {destination.Length} expected bytes.");
            }

            read += got;
        }
    }
}
