using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Blobs.Protocol;

/// <summary>
/// Which BLAKE3 chunks of one blob a request asks for.
/// </summary>
/// <remarks>
/// <para>
/// A set of half-open chunk intervals, held as the boundaries between them. An odd number of
/// boundaries means the last interval runs to the end of the blob, which is how "everything from
/// here on" is expressed without knowing the length.
/// </para>
/// <para>
/// On the wire the boundaries are delta-encoded varints, so the common cases are short: the whole
/// blob is a single boundary at zero.
/// </para>
/// </remarks>
public sealed class ChunkRanges : IEquatable<ChunkRanges>
{
    private readonly ulong[] _boundaries;

    private ChunkRanges(ulong[] boundaries) => _boundaries = boundaries;

    /// <summary>Selects nothing.</summary>
    public static ChunkRanges Empty { get; } = new([]);

    /// <summary>Selects the whole blob.</summary>
    public static ChunkRanges All { get; } = new([0]);

    /// <summary>The boundaries between selected and unselected runs, in chunks.</summary>
    public IReadOnlyList<ulong> Boundaries => _boundaries;

    /// <summary>Whether nothing is selected.</summary>
    public bool IsEmpty => _boundaries.Length == 0;

    /// <summary>Whether the entire blob is selected.</summary>
    public bool IsAll => _boundaries is [0];

    /// <summary>
    /// Selects the last chunk, which is also what proves how long the blob is.
    /// </summary>
    public static ChunkRanges LastChunk { get; } = new([ulong.MaxValue]);

    /// <summary>Selects the half-open chunk interval <c>[start, end)</c>.</summary>
    public static ChunkRanges Chunks(ulong start, ulong end)
    {
        if (end <= start)
        {
            return Empty;
        }

        return new([start, end]);
    }

    /// <summary>Selects everything from <paramref name="start"/> onwards.</summary>
    public static ChunkRanges From(ulong start) => new([start]);

    /// <summary>Creates a selection from raw boundaries, which must be strictly increasing.</summary>
    public static ChunkRanges FromBoundaries(IReadOnlyList<ulong> boundaries)
    {
        ArgumentNullException.ThrowIfNull(boundaries);

        for (var i = 1; i < boundaries.Count; i++)
        {
            if (boundaries[i] <= boundaries[i - 1])
            {
                throw new ArgumentException("Chunk boundaries must strictly increase.", nameof(boundaries));
            }
        }

        return new([.. boundaries]);
    }

    /// <summary>
    /// Adapts the selection to a blob of <paramref name="size"/> bytes, which is what both sides of
    /// a transfer do before they walk the tree.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Anything selected past the end of the blob is read as a request for the last chunk. That is
    /// what makes a size proof possible: a requester that does not know how long a blob is asks for
    /// chunk <see cref="ulong.MaxValue"/> and gets back the last chunk with the tree nodes above it,
    /// which together commit to the length.
    /// </para>
    /// <para>
    /// It also canonicalizes: a selection that happens to end exactly at the end of the blob becomes
    /// an open run, so it compares equal to "everything". Whether a subtree is fully selected decides
    /// whether its parent node goes on the wire, so an encoder and a decoder that disagreed about
    /// that would disagree about the byte stream.
    /// </para>
    /// </remarks>
    public ChunkRanges TruncateTo(long size)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(size);

        var chunks = (ulong)((size + Blake3.ChunkSize - 1) / Blake3.ChunkSize);
        var lastChunk = chunks == 0 ? 0 : chunks - 1;
        var keep = TruncatedLength(lastChunk);

        return keep == _boundaries.Length ? this : new ChunkRanges(_boundaries[..keep]);
    }

    /// <summary>
    /// Splits the selection into the part that applies to a subtree covering
    /// <c>[startChunk, middleChunk)</c> and the part that applies to its sibling.
    /// </summary>
    /// <remarks>
    /// Each half comes back renormalized, so a half that covers the whole of its subtree is
    /// <see cref="All"/> however it was written down. Without that, "all of this subtree" expressed
    /// as an explicit interval would take a different path through the encoder than the same set
    /// expressed as an open run.
    /// </remarks>
    public (ChunkRanges Left, ChunkRanges Right) SplitAt(ulong startChunk, ulong middleChunk)
    {
        var (found, index) = Search(middleChunk);

        // An odd index sits inside a selected run, so the right half has to keep the boundary that
        // opened it — or drop it, when the run ends exactly at the split.
        var rightFrom = (index & 1) == 0
            ? index
            : found
                ? Math.Min(index + 1, _boundaries.Length)
                : index - 1;

        var left = _boundaries[..index];
        var right = _boundaries[rightFrom..];

        return (
            left is [var first] && first <= startChunk ? All : new ChunkRanges(left),
            right is [var second] && second <= middleChunk ? All : new ChunkRanges(right));
    }

    private int TruncatedLength(ulong lastChunk)
    {
        var (found, index) = Search(lastChunk);

        if (found)
        {
            // As a start boundary the last chunk stays and everything after it goes. As an end
            // boundary it goes too, unless there is nothing behind it — dropping it reopens the run
            // so that it reaches the end of the blob.
            return (index & 1) == 0 || _boundaries.Length == index + 1 ? index + 1 : index;
        }

        // An even insertion point would start a run beyond the blob, which selects nothing. Keeping
        // one boundary past the last chunk is what leaves the run before it open.
        return (index & 1) == 0 && _boundaries.Length != index ? index + 1 : index;
    }

    private (bool Found, int Index) Search(ulong boundary)
    {
        var index = Array.BinarySearch(_boundaries, boundary);
        return index >= 0 ? (true, index) : (false, ~index);
    }

    /// <summary>Writes the delta-encoded boundaries.</summary>
    public void Write(PostcardWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        writer.WriteLength(_boundaries.Length);

        ulong previous = 0;
        foreach (var boundary in _boundaries)
        {
            writer.WriteVarUInt(boundary - previous);
            previous = boundary;
        }
    }

    /// <summary>Reads delta-encoded boundaries.</summary>
    public static ChunkRanges Read(ref PostcardReader reader)
    {
        var count = reader.ReadLength();
        var boundaries = new ulong[count];

        ulong previous = 0;
        for (var i = 0; i < count; i++)
        {
            var delta = reader.ReadVarUInt();

            // The first boundary is absolute; each later one is a gap, and a gap of zero would
            // describe an interval containing nothing.
            if (i > 0 && delta == 0)
            {
                throw new IrohProtocolException("Chunk boundaries must strictly increase.");
            }

            previous += delta;
            boundaries[i] = previous;
        }

        return new ChunkRanges(boundaries);
    }

    /// <inheritdoc/>
    public bool Equals(ChunkRanges? other) => other is not null && _boundaries.AsSpan().SequenceEqual(other._boundaries);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ChunkRanges);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var boundary in _boundaries)
        {
            hash.Add(boundary);
        }

        return hash.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() => IsAll ? "all" : IsEmpty ? "none" : $"[{string.Join(", ", _boundaries)}]";
}

/// <summary>
/// Which chunks to fetch from each blob in a sequence.
/// </summary>
/// <remarks>
/// <para>
/// A request names one hash, but that hash may be a sequence of further hashes, so the selection
/// has to say something about each of them. Rather than one entry per blob, this holds the points
/// at which the selection changes: an entry at offset <c>n</c> applies from blob <c>n</c> until the
/// next entry, and the last entry applies forever.
/// </para>
/// <para>
/// That is what makes "everything" a two-byte answer regardless of how many blobs there are, and it
/// is why the offsets are delta-encoded on the wire.
/// </para>
/// </remarks>
public sealed class ChunkRangesSeq : IEquatable<ChunkRangesSeq>
{
    private readonly (ulong Offset, ChunkRanges Ranges)[] _entries;

    private ChunkRangesSeq((ulong, ChunkRanges)[] entries) => _entries = entries;

    /// <summary>Selects nothing at all.</summary>
    public static ChunkRangesSeq Empty { get; } = new([]);

    /// <summary>Selects every chunk of every blob.</summary>
    public static ChunkRangesSeq All { get; } = new([(0, ChunkRanges.All)]);

    /// <summary>Selects the whole of the first blob and nothing after it.</summary>
    public static ChunkRangesSeq Root { get; } = new([(0, ChunkRanges.All), (1, ChunkRanges.Empty)]);

    /// <summary>Selects the last chunk of the first blob, which proves its length.</summary>
    public static ChunkRangesSeq VerifiedSize { get; } =
        new([(0, ChunkRanges.LastChunk), (1, ChunkRanges.Empty)]);

    /// <summary>The points at which the selection changes.</summary>
    public IReadOnlyList<(ulong Offset, ChunkRanges Ranges)> Entries => _entries;

    /// <summary>Whether this selects a single blob rather than a sequence.</summary>
    public bool IsBlob =>
        _entries is [(0, { IsAll: true }), (1, { IsEmpty: true })];

    /// <summary>Builds a selection that applies to one blob only.</summary>
    public static ChunkRangesSeq ForBlob(ChunkRanges ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        return new([(0, ranges), (1, ChunkRanges.Empty)]);
    }

    /// <summary>Builds a selection from one entry per blob, collapsing runs that repeat.</summary>
    public static ChunkRangesSeq FromRanges(IReadOnlyList<ChunkRanges> ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);

        var entries = new List<(ulong, ChunkRanges)>();
        ChunkRanges? previous = null;

        for (var i = 0; i < ranges.Count; i++)
        {
            if (previous is null || !previous.Equals(ranges[i]))
            {
                entries.Add(((ulong)i, ranges[i]));
                previous = ranges[i];
            }
        }

        // Without a closing entry the last one would apply to every blob after it too.
        if (previous is not null && !previous.IsEmpty)
        {
            entries.Add(((ulong)ranges.Count, ChunkRanges.Empty));
        }

        return new([.. entries]);
    }

    /// <summary>What is selected from the blob at <paramref name="offset"/>.</summary>
    public ChunkRanges this[ulong offset]
    {
        get
        {
            ChunkRanges result = ChunkRanges.Empty;
            foreach (var (entry, ranges) in _entries)
            {
                if (entry > offset)
                {
                    break;
                }

                result = ranges;
            }

            return result;
        }
    }

    /// <summary>
    /// The blobs this selects something from, in order, paired with what it selects from each.
    /// </summary>
    /// <remarks>
    /// This is the order a response arrives in, so a requester and a provider walk it in step. It is
    /// deliberately open-ended: a sequence whose last entry selects something applies that entry to
    /// every blob after it, so the caller stops when the hashes run out rather than when this does.
    /// </remarks>
    public IEnumerable<(ulong Offset, ChunkRanges Ranges)> NonEmpty()
    {
        if (_entries.Length == 0)
        {
            yield break;
        }

        var last = _entries[^1].Offset;

        for (ulong offset = 0; ; offset++)
        {
            var ranges = this[offset];

            if (!ranges.IsEmpty)
            {
                yield return (offset, ranges);
            }
            else if (offset >= last)
            {
                // Past the final entry with nothing selected, so nothing will ever be selected
                // again. Stopping here is what makes a closing empty entry terminate a request.
                yield break;
            }

            if (offset == ulong.MaxValue)
            {
                yield break;
            }
        }
    }

    /// <summary>Writes the sequence, with offsets delta-encoded.</summary>
    public void Write(PostcardWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        writer.WriteLength(_entries.Length);

        ulong previous = 0;
        foreach (var (offset, ranges) in _entries)
        {
            writer.WriteVarUInt(offset - previous);
            ranges.Write(writer);
            previous = offset;
        }
    }

    /// <summary>Reads a sequence written by <see cref="Write"/>.</summary>
    public static ChunkRangesSeq Read(ref PostcardReader reader)
    {
        var count = reader.ReadLength();
        var entries = new (ulong, ChunkRanges)[count];

        ulong previous = 0;
        for (var i = 0; i < count; i++)
        {
            var delta = reader.ReadVarUInt();
            if (i > 0 && delta == 0)
            {
                throw new IrohProtocolException("Chunk range offsets must strictly increase.");
            }

            previous += delta;
            entries[i] = (previous, ChunkRanges.Read(ref reader));
        }

        return new ChunkRangesSeq(entries);
    }

    /// <inheritdoc/>
    public bool Equals(ChunkRangesSeq? other) =>
        other is not null && _entries.AsSpan().SequenceEqual(other._entries);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as ChunkRangesSeq);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (var (offset, ranges) in _entries)
        {
            hash.Add(offset);
            hash.Add(ranges);
        }

        return hash.ToHashCode();
    }

    /// <inheritdoc/>
    public override string ToString() =>
        string.Join(", ", _entries.Select(entry => $"{entry.Offset}:{entry.Ranges}"));
}
