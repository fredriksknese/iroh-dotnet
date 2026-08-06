using Virsimo.Iroh.Base;
namespace Virsimo.Iroh.Blobs;

/// <summary>
/// A half-open range of BLAKE3 chunks, the unit a partial fetch works in.
/// </summary>
/// <remarks>
/// Ranges are expressed in chunks rather than bytes because that is the granularity verification
/// works at: a chunk is the smallest thing whose hash the tree commits to.
/// </remarks>
public readonly record struct ChunkRange(ulong Start, ulong End)
{
    /// <summary>Every chunk.</summary>
    public static ChunkRange All => new(0, ulong.MaxValue);

    /// <summary>Whether this range covers the whole blob.</summary>
    public bool IsAll => Start == 0 && End == ulong.MaxValue;

    /// <summary>Number of chunks covered, saturating for <see cref="All"/>.</summary>
    public ulong Count => End <= Start ? 0 : End - Start;

    /// <summary>The range of chunks covering a byte range.</summary>
    public static ChunkRange ForBytes(long offset, long length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(length);

        var start = (ulong)(offset / Blake3.ChunkSize);
        var end = length == 0
            ? start
            : (ulong)((offset + length + Blake3.ChunkSize - 1) / Blake3.ChunkSize);

        return new ChunkRange(start, end);
    }

    /// <summary>The byte offset this range starts at.</summary>
    public long ByteOffset => checked((long)Start * Blake3.ChunkSize);

    /// <summary>Whether a subtree of <paramref name="count"/> chunks starting at
    /// <paramref name="chunkIndex"/> overlaps this range.</summary>
    public bool Intersects(ulong chunkIndex, ulong count)
    {
        if (IsAll)
        {
            return true;
        }

        var subtreeEnd = count == 0 ? chunkIndex + 1 : chunkIndex + count;
        return chunkIndex < End && Start < subtreeEnd;
    }

    /// <summary>This range as the boundary set the wire format is written in.</summary>
    public Protocol.ChunkRanges ToChunkRanges() =>
        IsAll ? Protocol.ChunkRanges.All : Protocol.ChunkRanges.Chunks(Start, End);

    /// <summary>Splits this range into <paramref name="parts"/> roughly equal pieces.</summary>
    /// <remarks>Used by the downloader to spread one blob across several providers.</remarks>
    public IReadOnlyList<ChunkRange> Split(int parts, ulong totalChunks)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(parts, 1);

        var start = Start;
        var end = IsAll ? totalChunks : Math.Min(End, totalChunks);

        if (end <= start)
        {
            return [this];
        }

        var total = end - start;
        var slices = (ulong)Math.Min((ulong)parts, total);
        var per = total / slices;

        var ranges = new List<ChunkRange>((int)slices);
        for (ulong i = 0; i < slices; i++)
        {
            var from = start + (i * per);
            var to = i == slices - 1 ? end : from + per;
            ranges.Add(new ChunkRange(from, to));
        }

        return ranges;
    }

    /// <inheritdoc/>
    public override string ToString() => IsAll ? "all" : $"[{Start}, {End})";
}

/// <summary>The result of a partial verified read.</summary>
/// <param name="Data">
/// A buffer the size of the whole blob, in which only <paramref name="Range"/> has been written
/// and verified. Bytes outside the range are zero.
/// </param>
/// <param name="Length">The full length of the blob.</param>
/// <param name="Range">The chunk range that was actually verified.</param>
public readonly record struct VerifiedRange(byte[] Data, long Length, ChunkRange Range);
