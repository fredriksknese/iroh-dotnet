using System.Buffers.Binary;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// The variable-length integer encoding of RFC 9000 section 16, which is how a relay frame carries
/// its frame type.
/// </summary>
/// <remarks>
/// This is deliberately not the LEB128 varint that postcard uses, and the distinction is
/// load-bearing rather than academic: a handshake frame is a QUIC varint frame type immediately
/// followed by a postcard body, so both encodings appear in the same buffer. LEB128 carries a
/// continuation bit in the top bit of every byte; QUIC carries the whole length in the top two bits
/// of the first byte, so an encoding is always 1, 2, 4 or 8 bytes. For the frame types iroh defines
/// the two agree on one byte, which is exactly why mixing them up stays invisible until someone
/// adds a fourteenth frame type.
/// </remarks>
public static class QuicVarInt
{
    /// <summary>The largest representable value, 2^62 - 1.</summary>
    public const ulong MaxValue = (1UL << 62) - 1;

    /// <summary>Returns how many bytes <see cref="Write"/> produces for <paramref name="value"/>.</summary>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="value"/> exceeds <see cref="MaxValue"/>.</exception>
    public static int EncodedLength(ulong value)
    {
        ArgumentOutOfRangeException.ThrowIfGreaterThan(value, MaxValue);

        return value switch
        {
            < 1UL << 6 => 1,
            < 1UL << 14 => 2,
            < 1UL << 30 => 4,
            _ => 8,
        };
    }

    /// <summary>Writes <paramref name="value"/> in its shortest form, returning the bytes written.</summary>
    /// <exception cref="ArgumentException"><paramref name="destination"/> is too short.</exception>
    public static int Write(Span<byte> destination, ulong value)
    {
        var length = EncodedLength(value);
        if (destination.Length < length)
        {
            throw new ArgumentException(
                $"A varint for {value} needs {length} bytes, {destination.Length} available.",
                nameof(destination));
        }

        switch (length)
        {
            case 1:
                destination[0] = (byte)value;
                break;

            case 2:
                BinaryPrimitives.WriteUInt16BigEndian(destination, (ushort)(value | (1UL << 14)));
                break;

            case 4:
                BinaryPrimitives.WriteUInt32BigEndian(destination, (uint)(value | (2UL << 30)));
                break;

            default:
                BinaryPrimitives.WriteUInt64BigEndian(destination, value | (3UL << 62));
                break;
        }

        return length;
    }

    /// <summary>Reads a varint from the start of <paramref name="source"/>.</summary>
    /// <remarks>
    /// Non-minimal encodings are accepted, as RFC 9000 requires and as the reader on the other end
    /// of this protocol does: 37 may legitimately arrive as one byte or as eight.
    /// </remarks>
    /// <exception cref="IrohProtocolException"><paramref name="source"/> ends inside the varint.</exception>
    public static ulong Read(ReadOnlySpan<byte> source, out int bytesRead)
    {
        if (source.IsEmpty)
        {
            throw new IrohProtocolException("Truncated varint: no bytes to read.");
        }

        var length = 1 << (source[0] >> 6);
        if (source.Length < length)
        {
            throw new IrohProtocolException(
                $"Truncated varint: needed {length} bytes, {source.Length} remain.");
        }

        bytesRead = length;
        return length switch
        {
            1 => source[0],
            2 => (ulong)(BinaryPrimitives.ReadUInt16BigEndian(source) & 0x3FFF),
            4 => BinaryPrimitives.ReadUInt32BigEndian(source) & 0x3FFF_FFFF,
            _ => BinaryPrimitives.ReadUInt64BigEndian(source) & 0x3FFF_FFFF_FFFF_FFFF,
        };
    }
}
