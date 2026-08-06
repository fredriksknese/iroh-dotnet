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
