using System.Buffers.Binary;

namespace Virsimo.Iroh.Base;

/// <summary>
/// BLAKE3, implemented here rather than taken from a package because verified streaming needs the
/// chaining values of the internal tree, and a hash library that only returns a final digest
/// cannot provide them.
/// </summary>
/// <remarks>
/// This is the reference construction: 1 KiB chunks, each chunk hashed to a chaining value, and
/// chaining values combined pairwise into a binary tree whose left subtree always covers a power
/// of two chunks. Verified against the official test vectors.
/// </remarks>
public static class Blake3
{
    /// <summary>Bytes per chunk.</summary>
    public const int ChunkSize = 1024;

    /// <summary>Bytes per compression block.</summary>
    public const int BlockSize = 64;

    /// <summary>Bytes in a hash.</summary>
    public const int HashSize = 32;

    private const uint ChunkStart = 1 << 0;
    private const uint DeriveKeyContext = 1 << 5;
    private const uint DeriveKeyMaterial = 1 << 6;
    private const uint ChunkEnd = 1 << 1;
    private const uint Parent = 1 << 2;
    private const uint Root = 1 << 3;

    private static ReadOnlySpan<uint> Iv =>
    [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ];

    private static ReadOnlySpan<byte> MessagePermutation =>
    [
        2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
    ];

    /// <summary>
    /// Derives a key from context and key material, which is BLAKE3's third mode.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The context string is hashed first, and its output becomes the initial state for hashing the
    /// key material. That is what makes the result domain-separated: the same key material under a
    /// different context gives an unrelated key, with no way to work backwards.
    /// </para>
    /// <para>
    /// The relay handshake uses this rather than signing a challenge directly. A relay that chose
    /// its challenge maliciously could otherwise collect a signature over bytes of its choosing;
    /// signing a key derived from the challenge leaves it with nothing it can use elsewhere.
    /// </para>
    /// </remarks>
    public static byte[] DeriveKey(string context, ReadOnlySpan<byte> keyMaterial)
    {
        ArgumentNullException.ThrowIfNull(context);

        var contextKey = HashSubtree(
            System.Text.Encoding.UTF8.GetBytes(context),
            0,
            isRoot: true,
            Iv[..8],
            DeriveKeyContext);

        var derived = HashSubtree(keyMaterial, 0, isRoot: true, contextKey, DeriveKeyMaterial);

        var result = new byte[HashSize];
        WriteWords(derived, result);
        return result;
    }

    /// <summary>Hashes a complete input.</summary>
    public static byte[] Hash(ReadOnlySpan<byte> input)
    {
        var hash = new byte[HashSize];
        HashTo(input, hash);
        return hash;
    }

    /// <summary>Hashes a complete input into <paramref name="destination"/>.</summary>
    public static void HashTo(ReadOnlySpan<byte> input, Span<byte> destination)
    {
        if (destination.Length != HashSize)
        {
            throw new ArgumentException($"A BLAKE3 hash is {HashSize} bytes.", nameof(destination));
        }

        var root = HashSubtree(input, 0, isRoot: true);
        WriteWords(root, destination);
    }

    /// <summary>
    /// The chaining value of one chunk, as it appears in the tree.
    /// </summary>
    public static uint[] HashChunk(ReadOnlySpan<byte> chunk, ulong chunkIndex, bool isRoot) =>
        HashChunk(chunk, chunkIndex, isRoot, Iv[..8], 0);

    /// <summary>
    /// The chaining value of one chunk under a given key and mode flags.
    /// </summary>
    /// <remarks>
    /// The key replaces the initialization vector, which is how keyed hashing and key derivation
    /// are the same construction with a different starting state.
    /// </remarks>
    public static uint[] HashChunk(
        ReadOnlySpan<byte> chunk,
        ulong chunkIndex,
        bool isRoot,
        ReadOnlySpan<uint> key,
        uint modeFlags)
    {
        if (chunk.Length > ChunkSize)
        {
            throw new ArgumentException("A chunk is at most 1024 bytes.", nameof(chunk));
        }

        var cv = key.ToArray();
        var blocks = Math.Max(1, (chunk.Length + BlockSize - 1) / BlockSize);

        Span<byte> block = stackalloc byte[BlockSize];

        for (var i = 0; i < blocks; i++)
        {
            var offset = i * BlockSize;
            var blockLength = Math.Min(BlockSize, chunk.Length - offset);
            if (blockLength < 0)
            {
                blockLength = 0;
            }

            block.Clear();
            chunk.Slice(offset, blockLength).CopyTo(block);

            var flags = modeFlags;
            if (i == 0)
            {
                flags |= ChunkStart;
            }

            if (i == blocks - 1)
            {
                flags |= ChunkEnd;
                if (isRoot)
                {
                    flags |= Root;
                }
            }

            cv = Compress(cv, block, chunkIndex, (uint)blockLength, flags)[..8];
        }

        return cv;
    }

    /// <summary>Combines two child chaining values into their parent.</summary>
    public static uint[] ParentCv(ReadOnlySpan<uint> left, ReadOnlySpan<uint> right, bool isRoot) =>
        ParentCv(left, right, isRoot, Iv[..8], 0);

    /// <summary>Combines two chaining values under a given key and mode flags.</summary>
    public static uint[] ParentCv(
        ReadOnlySpan<uint> left,
        ReadOnlySpan<uint> right,
        bool isRoot,
        ReadOnlySpan<uint> key,
        uint modeFlags)
    {
        Span<byte> block = stackalloc byte[BlockSize];
        WriteWords(left, block[..32]);
        WriteWords(right, block[32..]);

        var flags = Parent | modeFlags | (isRoot ? Root : 0u);
        return Compress(key.ToArray(), block, 0, BlockSize, flags)[..8];
    }

    /// <summary>Combines two child hashes into their parent hash.</summary>
    public static byte[] ParentHash(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right, bool isRoot)
    {
        var parent = ParentCv(ReadWords(left), ReadWords(right), isRoot);
        var result = new byte[HashSize];
        WriteWords(parent, result);
        return result;
    }

    /// <summary>
    /// Hashes a subtree covering <paramref name="input"/>, whose first chunk is
    /// <paramref name="chunkIndex"/>.
    /// </summary>
    public static uint[] HashSubtree(ReadOnlySpan<byte> input, ulong chunkIndex, bool isRoot) =>
        HashSubtree(input, chunkIndex, isRoot, Iv[..8], 0);

    /// <summary>
    /// The chaining value of a subtree, in the 32-byte form a tree node carries on the wire.
    /// </summary>
    public static byte[] SubtreeHash(ReadOnlySpan<byte> input, ulong chunkIndex, bool isRoot)
    {
        var result = new byte[HashSize];
        WriteWords(HashSubtree(input, chunkIndex, isRoot), result);
        return result;
    }

    /// <summary>The chaining value of a subtree under a given key and mode flags.</summary>
    public static uint[] HashSubtree(
        ReadOnlySpan<byte> input,
        ulong chunkIndex,
        bool isRoot,
        ReadOnlySpan<uint> key,
        uint modeFlags)
    {
        if (input.Length <= ChunkSize)
        {
            return HashChunk(input, chunkIndex, isRoot, key, modeFlags);
        }

        var leftChunks = LeftChunkCount(input.Length);
        var split = (int)(leftChunks * ChunkSize);

        var left = HashSubtree(input[..split], chunkIndex, isRoot: false, key, modeFlags);
        var right = HashSubtree(input[split..], chunkIndex + leftChunks, isRoot: false, key, modeFlags);

        return ParentCv(left, right, isRoot, key, modeFlags);
    }

    /// <summary>
    /// How many chunks belong to the left subtree: the largest power of two strictly smaller than
    /// the total. This is what makes the tree shape depend only on length.
    /// </summary>
    public static ulong LeftChunkCount(long length)
    {
        var chunks = (ulong)((length + ChunkSize - 1) / ChunkSize);
        ulong left = 1;
        while (left * 2 < chunks)
        {
            left *= 2;
        }

        return left;
    }

    /// <summary>Reads little-endian words, as the compression function consumes them.</summary>
    public static uint[] ReadWords(ReadOnlySpan<byte> bytes)
    {
        var words = new uint[bytes.Length / 4];
        for (var i = 0; i < words.Length; i++)
        {
            words[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes[(i * 4)..]);
        }

        return words;
    }

    /// <summary>Writes words back out in little-endian order.</summary>
    public static void WriteWords(ReadOnlySpan<uint> words, Span<byte> destination)
    {
        for (var i = 0; i < words.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(destination[(i * 4)..], words[i]);
        }
    }

    private static uint[] Compress(
        ReadOnlySpan<uint> chainingValue,
        ReadOnlySpan<byte> block,
        ulong counter,
        uint blockLength,
        uint flags)
    {
        var m = ReadWords(block);

        Span<uint> state =
        [
            chainingValue[0], chainingValue[1], chainingValue[2], chainingValue[3],
            chainingValue[4], chainingValue[5], chainingValue[6], chainingValue[7],
            Iv[0], Iv[1], Iv[2], Iv[3],
            (uint)counter, (uint)(counter >> 32), blockLength, flags,
        ];

        for (var round = 0; round < 7; round++)
        {
            Round(state, m);

            if (round < 6)
            {
                var permuted = new uint[16];
                for (var i = 0; i < 16; i++)
                {
                    permuted[i] = m[MessagePermutation[i]];
                }

                m = permuted;
            }
        }

        var output = new uint[16];
        for (var i = 0; i < 8; i++)
        {
            output[i] = state[i] ^ state[i + 8];
            output[i + 8] = state[i + 8] ^ chainingValue[i];
        }

        return output;
    }

    private static void Round(Span<uint> state, ReadOnlySpan<uint> m)
    {
        Mix(state, 0, 4, 8, 12, m[0], m[1]);
        Mix(state, 1, 5, 9, 13, m[2], m[3]);
        Mix(state, 2, 6, 10, 14, m[4], m[5]);
        Mix(state, 3, 7, 11, 15, m[6], m[7]);

        Mix(state, 0, 5, 10, 15, m[8], m[9]);
        Mix(state, 1, 6, 11, 12, m[10], m[11]);
        Mix(state, 2, 7, 8, 13, m[12], m[13]);
        Mix(state, 3, 4, 9, 14, m[14], m[15]);
    }

    private static void Mix(Span<uint> state, int a, int b, int c, int d, uint mx, uint my)
    {
        state[a] = state[a] + state[b] + mx;
        state[d] = uint.RotateRight(state[d] ^ state[a], 16);
        state[c] += state[d];
        state[b] = uint.RotateRight(state[b] ^ state[c], 12);
        state[a] = state[a] + state[b] + my;
        state[d] = uint.RotateRight(state[d] ^ state[a], 8);
        state[c] += state[d];
        state[b] = uint.RotateRight(state[b] ^ state[c], 7);
    }
}
