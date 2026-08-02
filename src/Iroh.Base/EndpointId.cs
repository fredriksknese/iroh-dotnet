using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Iroh.Base;

/// <summary>
/// The public key that globally identifies an endpoint — iroh's "networking by public key".
/// </summary>
/// <remarks>
/// An <see cref="EndpointId"/> is both the address you dial and the identity you authenticate:
/// a connection is only established if the peer proves possession of the matching private key.
/// It renders as z-base-32, the same as upstream iroh.
/// </remarks>
[StructLayout(LayoutKind.Sequential)]
public readonly struct EndpointId : IEquatable<EndpointId>, ISpanFormattable
{
    /// <summary>Length in bytes of an endpoint identity.</summary>
    public const int Size = 32;

    /// <summary>Length in characters of the z-base-32 rendering of an endpoint identity.</summary>
    public const int StringLength = 52;

    private readonly Bytes32 _value;

    /// <summary>Creates an identity from its 32 raw bytes.</summary>
    /// <exception cref="ArgumentException"><paramref name="value"/> is not 32 bytes long.</exception>
    public EndpointId(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
        {
            throw new ArgumentException($"An endpoint id is {Size} bytes, got {value.Length}.", nameof(value));
        }

        _value = default;
        value.CopyTo(AsWritableSpan(ref Unsafe.AsRef(in _value)));
    }

    /// <summary>The raw bytes of the identity.</summary>
    [UnscopedRef]
    public ReadOnlySpan<byte> Span => MemoryMarshal.CreateReadOnlySpan(in Unsafe.As<Bytes32, byte>(ref Unsafe.AsRef(in _value)), Size);

    /// <summary>Copies the identity into a new array.</summary>
    public byte[] ToArray() => Span.ToArray();

    /// <summary>Parses a z-base-32 endpoint identity.</summary>
    /// <exception cref="FormatException">The text is not a valid endpoint identity.</exception>
    public static EndpointId Parse(ReadOnlySpan<char> text) =>
        TryParse(text, out var id) ? id : throw new FormatException($"'{text}' is not a valid endpoint id.");

    /// <summary>Parses a z-base-32 endpoint identity, returning false instead of throwing.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out EndpointId endpointId)
    {
        endpointId = default;
        if (text.Length != StringLength || !ZBase32.TryDecode(text, out var decoded) || decoded.Length != Size)
        {
            return false;
        }

        endpointId = new EndpointId(decoded);
        return true;
    }

    /// <inheritdoc/>
    public override string ToString() => ZBase32.Encode(Span);

    /// <summary>
    /// A short prefix of the identity, for logs where the full 52 characters are noise.
    /// </summary>
    public string ToShortString() => ToString()[..8];

    string IFormattable.ToString(string? format, IFormatProvider? formatProvider) => ToString();

    bool ISpanFormattable.TryFormat(
        Span<char> destination,
        out int charsWritten,
        ReadOnlySpan<char> format,
        IFormatProvider? provider)
    {
        var text = ToString();
        if (destination.Length < text.Length)
        {
            charsWritten = 0;
            return false;
        }

        text.CopyTo(destination);
        charsWritten = text.Length;
        return true;
    }

    /// <inheritdoc/>
    public bool Equals(EndpointId other) => Span.SequenceEqual(other.Span);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is EndpointId other && Equals(other);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.AddBytes(Span);
        return hash.ToHashCode();
    }

    /// <summary>Compares two identities for equality.</summary>
    public static bool operator ==(EndpointId left, EndpointId right) => left.Equals(right);

    /// <summary>Compares two identities for inequality.</summary>
    public static bool operator !=(EndpointId left, EndpointId right) => !left.Equals(right);

    private static Span<byte> AsWritableSpan(ref Bytes32 value) =>
        MemoryMarshal.CreateSpan(ref Unsafe.As<Bytes32, byte>(ref value), Size);

    [InlineArray(Size)]
    private struct Bytes32
    {
        private byte _element0;
    }
}
