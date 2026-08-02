using System.Buffers.Binary;
using Iroh.Base;

namespace Iroh.Blobs;

/// <summary>
/// BLAKE3 verified streaming, the mechanism that makes content addressing useful over a network:
/// a receiver that knows only the hash can verify every byte as it arrives, and stops at the first
/// one that does not belong.
/// </summary>
/// <remarks>
/// <para>
/// The encoding is a pre-order walk of the BLAKE3 tree: an 8-byte little-endian length, then for
/// every internal node the two child chaining values, then the subtrees. Leaves are the chunk
/// bytes themselves.
/// </para>
/// <para>
/// Verification is what matters. Each node is checked against the hash its parent promised before
/// its children are read, so a corrupted or malicious byte cannot be handed to the caller and then
/// retracted — it is rejected before it is returned. The tests tamper with a byte in the middle of
/// a multi-chunk blob to prove exactly that.
/// </para>
/// </remarks>
public static class VerifiedStream
{
    /// <summary>Largest blob this implementation will accept from a peer.</summary>
    public const long MaxLength = 1L << 32;

    /// <summary>Encodes <paramref name="data"/> as a verified stream.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> data)
    {
        using var buffer = new MemoryStream();

        Span<byte> length = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(length, (ulong)data.Length);
        buffer.Write(length);

        EncodeSubtree(buffer, data, 0);
        return buffer.ToArray();
    }

    private static void EncodeSubtree(Stream output, ReadOnlySpan<byte> data, ulong chunkIndex)
    {
        if (data.Length <= Blake3.ChunkSize)
        {
            output.Write(data);
            return;
        }

        var leftChunks = Blake3.LeftChunkCount(data.Length);
        var split = (int)(leftChunks * Blake3.ChunkSize);

        Span<byte> children = stackalloc byte[64];
        Blake3.WriteWords(Blake3.HashSubtree(data[..split], chunkIndex, isRoot: false), children[..32]);
        Blake3.WriteWords(Blake3.HashSubtree(data[split..], chunkIndex + leftChunks, isRoot: false), children[32..]);
        output.Write(children);

        EncodeSubtree(output, data[..split], chunkIndex);
        EncodeSubtree(output, data[split..], chunkIndex + leftChunks);
    }

    /// <summary>
    /// Reads a verified stream, checking every node against <paramref name="expected"/>.
    /// </summary>
    /// <exception cref="IrohProtocolException">
    /// The stream is truncated, oversized, or does not hash to the expected value.
    /// </exception>
    public static async Task<byte[]> DecodeAsync(
        Stream input,
        Hash expected,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        var lengthBytes = new byte[8];
        await ReadExactlyAsync(input, lengthBytes, cancellationToken).ConfigureAwait(false);
        var length = (long)BinaryPrimitives.ReadUInt64LittleEndian(lengthBytes);

        if (length is < 0 or > MaxLength)
        {
            throw new IrohProtocolException($"A blob of {length} bytes is out of range.");
        }

        var data = new byte[length];
        await DecodeSubtreeAsync(
                input,
                data,
                offset: 0,
                length: (int)length,
                expected.Span.ToArray(),
                chunkIndex: 0,
                isRoot: true,
                cancellationToken)
            .ConfigureAwait(false);

        return data;
    }

    private static async Task DecodeSubtreeAsync(
        Stream input,
        byte[] destination,
        int offset,
        int length,
        byte[] expected,
        ulong chunkIndex,
        bool isRoot,
        CancellationToken cancellationToken)
    {
        // The size of this subtree is known from the recursion, not derivable from the offset:
        // offset 0 is the start of the root, of its left child, of that node's left child, and so
        // on, so deriving it here would silently verify the wrong shape.
        if (length <= Blake3.ChunkSize)
        {
            var chunk = destination.AsMemory(offset, length);
            await ReadExactlyAsync(input, chunk, cancellationToken).ConfigureAwait(false);

            var actual = new byte[Hash.Size];
            Blake3.WriteWords(Blake3.HashChunk(chunk.Span, chunkIndex, isRoot), actual);

            if (!actual.AsSpan().SequenceEqual(expected))
            {
                throw new IrohProtocolException(
                    $"Verification failed at byte {offset}: the data does not match the hash it was requested by.");
            }

            return;
        }

        var children = new byte[64];
        await ReadExactlyAsync(input, children, cancellationToken).ConfigureAwait(false);

        var parent = Blake3.ParentHash(children.AsSpan(0, 32), children.AsSpan(32), isRoot);
        if (!parent.AsSpan().SequenceEqual(expected))
        {
            throw new IrohProtocolException(
                $"Verification failed at byte {offset}: a tree node does not match its parent.");
        }

        var leftChunks = Blake3.LeftChunkCount(length);
        var split = (int)(leftChunks * Blake3.ChunkSize);

        await DecodeSubtreeAsync(
                input,
                destination,
                offset,
                split,
                children[..32],
                chunkIndex,
                isRoot: false,
                cancellationToken)
            .ConfigureAwait(false);

        await DecodeSubtreeAsync(
                input,
                destination,
                offset + split,
                length - split,
                children[32..],
                chunkIndex + leftChunks,
                isRoot: false,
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
