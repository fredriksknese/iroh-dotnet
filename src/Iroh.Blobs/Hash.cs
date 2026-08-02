using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Iroh.Base;

namespace Iroh.Blobs;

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

    /// <summary>Parses the z-base-32 form.</summary>
    public static Hash Parse(string text) =>
        TryParse(text, out var hash) ? hash : throw new FormatException($"'{text}' is not a valid hash.");

    /// <summary>Parses the z-base-32 form, returning false instead of throwing.</summary>
    public static bool TryParse(string? text, out Hash hash)
    {
        hash = default;
        if (string.IsNullOrEmpty(text) || !ZBase32.TryDecode(text, out var decoded) || decoded.Length != Size)
        {
            return false;
        }

        hash = new Hash(decoded);
        return true;
    }

    /// <inheritdoc/>
    public override string ToString() => ZBase32.Encode(Span);

    /// <summary>A short prefix, for logs.</summary>
    public string ToShortString() => ToString()[..8];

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
