using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Blobs;

/// <summary>
/// A blob whose contents are a sequence of hashes, which is how several blobs become one thing you
/// can share with a single ticket — a directory, a dataset, a multi-file transfer.
/// </summary>
/// <remarks>
/// The encoding is deliberately trivial: 32 bytes per entry and nothing else. A sequence is itself
/// an ordinary blob, so it is fetched and verified by exactly the same machinery as its members,
/// and no new trust assumptions appear.
/// </remarks>
public sealed class HashSeq
{
    private readonly Hash[] _hashes;

    /// <summary>Creates a sequence.</summary>
    public HashSeq(IEnumerable<Hash> hashes)
    {
        ArgumentNullException.ThrowIfNull(hashes);
        _hashes = [.. hashes];
    }

    /// <summary>The hashes in order.</summary>
    public IReadOnlyList<Hash> Hashes => _hashes;

    /// <summary>How many entries the sequence has.</summary>
    public int Count => _hashes.Length;

    /// <summary>The entry at <paramref name="index"/>.</summary>
    public Hash this[int index] => _hashes[index];

    /// <summary>Serializes the sequence to its blob contents.</summary>
    public byte[] Encode()
    {
        var bytes = new byte[_hashes.Length * Hash.Size];
        for (var i = 0; i < _hashes.Length; i++)
        {
            _hashes[i].Span.CopyTo(bytes.AsSpan(i * Hash.Size));
        }

        return bytes;
    }

    /// <summary>Parses blob contents as a sequence.</summary>
    /// <exception cref="IrohProtocolException">The length is not a multiple of the hash size.</exception>
    public static HashSeq Decode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length % Hash.Size != 0)
        {
            throw new IrohProtocolException(
                $"A hash sequence is a multiple of {Hash.Size} bytes; got {bytes.Length}.");
        }

        var hashes = new Hash[bytes.Length / Hash.Size];
        for (var i = 0; i < hashes.Length; i++)
        {
            hashes[i] = new Hash(bytes.Slice(i * Hash.Size, Hash.Size));
        }

        return new HashSeq(hashes);
    }

    /// <summary>Parses blob contents as a sequence, returning false instead of throwing.</summary>
    public static bool TryDecode(ReadOnlySpan<byte> bytes, out HashSeq? sequence)
    {
        sequence = null;
        if (bytes.Length % Hash.Size != 0)
        {
            return false;
        }

        sequence = Decode(bytes);
        return true;
    }

    /// <summary>Adds every blob to <paramref name="store"/> and stores a sequence naming them.</summary>
    /// <returns>The hash of the sequence blob.</returns>
    public static Hash Store(IBlobStore store, IEnumerable<ReadOnlyMemory<byte>> blobs)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(blobs);

        var hashes = blobs.Select(blob => store.Add(blob.Span)).ToArray();
        return store.Add(new HashSeq(hashes).Encode());
    }

    /// <inheritdoc/>
    public override string ToString() => $"HashSeq({Count} entries)";
}
