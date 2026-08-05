using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Virsimo.Iroh.Base.Coding;

/// <summary>
/// Writes the <a href="https://postcard.jamesmunns.com/wire-format">postcard</a> wire format, the
/// serde encoding Rust iroh uses for tickets, relay handshake frames, blob requests and gossip
/// messages.
/// </summary>
/// <remarks>
/// <para>
/// Postcard is a non-self-describing format: the reader has to know the shape of what it is
/// reading. Structs contribute nothing of their own, so a struct is just its fields written back
/// to back; enums are a varint discriminant followed by the payload of that variant.
/// </para>
/// <para>
/// Integers wider than a byte are LEB128 varints, and signed integers are zigzagged first. A
/// <c>u8</c> is written raw, which is why fixed byte arrays such as an <c>[u8; 32]</c> public key
/// appear on the wire with no length prefix at all — serde sees them as tuples of bytes.
/// </para>
/// </remarks>
public sealed class PostcardWriter
{
    private readonly ArrayBufferWriter<byte> _buffer;

    /// <summary>Creates a writer.</summary>
    public PostcardWriter(int initialCapacity = 256) => _buffer = new ArrayBufferWriter<byte>(initialCapacity);

    /// <summary>Number of bytes written so far.</summary>
    public int Length => _buffer.WrittenCount;

    /// <summary>The bytes written so far.</summary>
    public ReadOnlySpan<byte> WrittenSpan => _buffer.WrittenSpan;

    /// <summary>Copies the written bytes into a new array.</summary>
    public byte[] ToArray() => _buffer.WrittenSpan.ToArray();

    /// <summary>Writes a <c>u8</c>, which postcard leaves unencoded.</summary>
    public void WriteByte(byte value)
    {
        var span = _buffer.GetSpan(1);
        span[0] = value;
        _buffer.Advance(1);
    }

    /// <summary>Writes raw bytes, as a fixed-size <c>[u8; N]</c> is written.</summary>
    public void WriteRawBytes(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return;
        }

        var span = _buffer.GetSpan(value.Length);
        value.CopyTo(span);
        _buffer.Advance(value.Length);
    }

    /// <summary>Writes a <c>bool</c>.</summary>
    public void WriteBool(bool value) => WriteByte(value ? (byte)1 : (byte)0);

    /// <summary>Writes an unsigned integer as an LEB128 varint.</summary>
    public void WriteVarUInt(ulong value)
    {
        while (value >= 0x80)
        {
            WriteByte((byte)(value | 0x80));
            value >>= 7;
        }

        WriteByte((byte)value);
    }

    /// <summary>Writes a signed integer, zigzagged then written as a varint.</summary>
    public void WriteVarInt(long value) => WriteVarUInt(ZigZag.Encode(value));

    /// <summary>Writes a sequence length, or the length of a byte string or string.</summary>
    public void WriteLength(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        WriteVarUInt((ulong)length);
    }

    /// <summary>Writes an enum variant discriminant.</summary>
    public void WriteVariant(uint discriminant) => WriteVarUInt(discriminant);

    /// <summary>Writes a <c>Vec&lt;u8&gt;</c> or <c>serde_bytes</c> field: a length then the bytes.</summary>
    public void WriteByteString(ReadOnlySpan<byte> value)
    {
        WriteLength(value.Length);
        WriteRawBytes(value);
    }

    /// <summary>Writes a <c>String</c>: a length in bytes, then UTF-8.</summary>
    public void WriteString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);

        var byteCount = Encoding.UTF8.GetByteCount(value);
        WriteLength(byteCount);
        if (byteCount == 0)
        {
            return;
        }

        var span = _buffer.GetSpan(byteCount);
        Encoding.UTF8.GetBytes(value, span);
        _buffer.Advance(byteCount);
    }

    /// <summary>Writes the discriminant of an <c>Option</c>, returning whether a value follows.</summary>
    public bool WriteOption(bool hasValue)
    {
        WriteByte(hasValue ? (byte)1 : (byte)0);
        return hasValue;
    }

    /// <summary>Writes a 32-byte endpoint identity, as serde writes an <c>[u8; 32]</c>.</summary>
    public void WriteEndpointId(EndpointId value) => WriteRawBytes(value.Span);

    /// <summary>
    /// Writes a <c>SocketAddr</c>: variant 0 with four raw bytes for IPv4, variant 1 with sixteen
    /// for IPv6, then the port as a varint. Scope and flow information are not part of the format.
    /// </summary>
    public void WriteSocketAddress(IPEndPoint value)
    {
        ArgumentNullException.ThrowIfNull(value);

        Span<byte> address = stackalloc byte[16];
        if (!value.Address.TryWriteBytes(address, out var written))
        {
            throw new IrohProtocolException($"Could not encode address '{value.Address}'.");
        }

        switch (value.AddressFamily)
        {
            case AddressFamily.InterNetwork when written == 4:
                WriteVariant(0);
                break;

            case AddressFamily.InterNetworkV6 when written == 16:
                WriteVariant(1);
                break;

            default:
                throw new IrohProtocolException(
                    $"'{value.Address}' is neither an IPv4 nor an IPv6 address.");
        }

        WriteRawBytes(address[..written]);
        WriteVarUInt((ulong)(ushort)value.Port);
    }
}

/// <summary>
/// Reads the postcard wire format written by <see cref="PostcardWriter"/>.
/// </summary>
/// <remarks>
/// Every read is bounds-checked and raises <see cref="IrohProtocolException"/> on truncated or
/// malformed input, so a hostile peer cannot turn a short frame into an
/// <see cref="IndexOutOfRangeException"/> somewhere further up the stack.
/// </remarks>
public ref struct PostcardReader
{
    private readonly ReadOnlySpan<byte> _buffer;
    private int _position;

    /// <summary>Creates a reader over <paramref name="buffer"/>.</summary>
    public PostcardReader(ReadOnlySpan<byte> buffer)
    {
        _buffer = buffer;
        _position = 0;
    }

    /// <summary>Bytes not yet consumed.</summary>
    public readonly int Remaining => _buffer.Length - _position;

    /// <summary>Whether the whole buffer has been consumed.</summary>
    public readonly bool IsAtEnd => Remaining == 0;

    /// <summary>The not-yet-consumed bytes, without consuming them.</summary>
    public readonly ReadOnlySpan<byte> RemainingSpan => _buffer[_position..];

    /// <summary>Reads a <c>u8</c>.</summary>
    public byte ReadByte()
    {
        EnsureAvailable(1);
        return _buffer[_position++];
    }

    /// <summary>Reads exactly <paramref name="count"/> raw bytes.</summary>
    public ReadOnlySpan<byte> ReadRawBytes(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        EnsureAvailable(count);
        var result = _buffer.Slice(_position, count);
        _position += count;
        return result;
    }

    /// <summary>Reads a <c>bool</c>, rejecting values other than 0 and 1 as postcard does.</summary>
    public bool ReadBool() => ReadByte() switch
    {
        0 => false,
        1 => true,
        var other => throw new IrohProtocolException($"{other} is not a postcard bool."),
    };

    /// <summary>Reads an LEB128 varint of at most <paramref name="bits"/> significant bits.</summary>
    public ulong ReadVarUInt(int bits = 64)
    {
        var maxBytes = (bits + 6) / 7;

        ulong result = 0;
        for (var i = 0; i < maxBytes; i++)
        {
            var b = ReadByte();
            var payload = (ulong)(b & 0x7f);

            var shift = i * 7;
            if (shift < 64 && payload << shift >> shift != payload)
            {
                throw new IrohProtocolException($"Varint does not fit in {bits} bits.");
            }

            result |= payload << shift;

            if ((b & 0x80) == 0)
            {
                if (bits < 64 && result >> bits != 0)
                {
                    throw new IrohProtocolException($"Varint does not fit in {bits} bits.");
                }

                return result;
            }
        }

        throw new IrohProtocolException($"Varint is longer than {maxBytes} bytes.");
    }

    /// <summary>Reads a zigzagged signed varint.</summary>
    public long ReadVarInt(int bits = 64) => ZigZag.Decode(ReadVarUInt(bits));

    /// <summary>Reads a length, rejecting anything longer than what is left in the buffer.</summary>
    public int ReadLength()
    {
        var length = ReadVarUInt();
        if (length > (ulong)Remaining)
        {
            throw new IrohProtocolException(
                $"Length claims {length} bytes but only {Remaining} remain.");
        }

        return (int)length;
    }

    /// <summary>Reads an enum variant discriminant.</summary>
    public uint ReadVariant() => (uint)ReadVarUInt(32);

    /// <summary>Reads a length-prefixed byte string.</summary>
    public ReadOnlySpan<byte> ReadByteString() => ReadRawBytes(ReadLength());

    /// <summary>Reads a length-prefixed UTF-8 string.</summary>
    public string ReadString() => Encoding.UTF8.GetString(ReadByteString());

    /// <summary>Reads the discriminant of an <c>Option</c>.</summary>
    public bool ReadOption() => ReadByte() switch
    {
        0 => false,
        1 => true,
        var other => throw new IrohProtocolException($"{other} is not a postcard option tag."),
    };

    /// <summary>Reads a 32-byte endpoint identity.</summary>
    public EndpointId ReadEndpointId() => new(ReadRawBytes(EndpointId.Size));

    /// <summary>Reads a <c>SocketAddr</c>.</summary>
    public IPEndPoint ReadSocketAddress()
    {
        var variant = ReadVariant();
        var length = variant switch
        {
            0 => 4,
            1 => 16,
            _ => throw new IrohProtocolException($"Unknown SocketAddr variant {variant}."),
        };

        var address = new IPAddress(ReadRawBytes(length));
        var port = (ushort)ReadVarUInt(16);
        return new IPEndPoint(address, port);
    }

    /// <summary>Throws unless the whole buffer has been consumed.</summary>
    public readonly void EnsureFullyConsumed()
    {
        if (!IsAtEnd)
        {
            throw new IrohProtocolException($"{Remaining} trailing bytes after the end of the message.");
        }
    }

    private readonly void EnsureAvailable(int count)
    {
        if (count > Remaining)
        {
            throw new IrohProtocolException($"Truncated message: needed {count} bytes, {Remaining} remain.");
        }
    }
}

/// <summary>Zigzag mapping between signed integers and the unsigned varints postcard writes.</summary>
internal static class ZigZag
{
    public static ulong Encode(long value) => (ulong)((value << 1) ^ (value >> 63));

    public static long Decode(ulong value) => (long)(value >> 1) ^ -(long)(value & 1);
}
