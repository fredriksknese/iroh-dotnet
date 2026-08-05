using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Blobs;

/// <summary>
/// A BLAKE3 hash: the name of a blob, and everything needed to verify it.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
public readonly struct Hash : IEquatable<Hash>
{
    /// <summary>Length in bytes.</summary>
    public const int Size = 32;

    private readonly Bytes32 _value;

    /// <summary>Creates a hash from its raw bytes.</summary>
    public Hash(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
        {
            throw new ArgumentException($"A hash is {Size} bytes, got {value.Length}.", nameof(value));
        }

        _value = default;
        value.CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.As<Bytes32, byte>(ref Unsafe.AsRef(in _value)), Size));
    }

    /// <summary>Hashes <paramref name="data"/>.</summary>
    public static Hash Of(ReadOnlySpan<byte> data) => new(Blake3.Hash(data));

    /// <summary>The raw bytes.</summary>
    public ReadOnlySpan<byte> Span =>
        MemoryMarshal.CreateReadOnlySpan(in Unsafe.As<Bytes32, byte>(ref Unsafe.AsRef(in _value)), Size);

    /// <summary>Copies the hash into a new array.</summary>
    public byte[] ToArray() => Span.ToArray();

    /// <summary>Parses the hex or base32 form.</summary>
    public static Hash Parse(string text) =>
        TryParse(text, out var hash) ? hash : throw new FormatException($"'{text}' is not a valid hash.");

    /// <summary>Parses the hex or base32 form, returning false instead of throwing.</summary>
    /// <remarks>
    /// 64 characters are read as hex and anything else as base32, the same split iroh-blobs makes.
    /// </remarks>
    public static bool TryParse(string? text, out Hash hash)
    {
        hash = default;
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        byte[] decoded;
        if (text.Length == Size * 2)
        {
            var bytes = new byte[Size];
            if (!Hex.TryDecode(text, bytes))
            {
                return false;
            }

            decoded = bytes;
        }
        else if (!Base32.TryDecode(text, out decoded) || decoded.Length != Size)
        {
            return false;
        }

        hash = new Hash(decoded);
        return true;
    }

    /// <summary>The hex form, which is what iroh-blobs renders a hash as.</summary>
    public override string ToString() => Convert.ToHexStringLower(Span);

    /// <summary>The base32 form, which iroh-blobs also accepts.</summary>
    public string ToBase32String() => Base32.EncodeLower(Span);

    /// <summary>A short prefix, for logs.</summary>
    public string ToShortString() => ToString()[..10];

    /// <inheritdoc/>
    public bool Equals(Hash other) => Span.SequenceEqual(other.Span);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is Hash other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(Span);
        return hash.ToHashCode();
    }

    /// <summary>Compares two hashes.</summary>
    public static bool operator ==(Hash left, Hash right) => left.Equals(right);

    /// <summary>Compares two hashes.</summary>
    public static bool operator !=(Hash left, Hash right) => !left.Equals(right);

    [InlineArray(Size)]
    private struct Bytes32
    {
        private byte _element0;
    }
}
