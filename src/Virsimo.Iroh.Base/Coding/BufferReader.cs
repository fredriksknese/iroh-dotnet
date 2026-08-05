using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Virsimo.Iroh.Base.Coding;

/// <summary>
/// The counterpart to <see cref="BufferWriter"/>.
/// </summary>
/// <remarks>
/// Every read is bounds-checked and raises <see cref="IrohProtocolException"/> on truncated or
/// malformed input, so a hostile peer cannot turn a short frame into an
/// <see cref="IndexOutOfRangeException"/> somewhere further up the stack.
/// </remarks>
public ref struct BufferReader
{
    private readonly ReadOnlySpan<byte> _buffer;
    private int _position;

    /// <summary>Creates a reader over <paramref name="buffer"/>.</summary>
    public BufferReader(ReadOnlySpan<byte> buffer)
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

    /// <summary>Reads a single byte.</summary>
    public byte ReadByte()
    {
        EnsureAvailable(1);
        return _buffer[_position++];
    }

    /// <summary>Reads exactly <paramref name="count"/> raw bytes.</summary>
    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        EnsureAvailable(count);
        var result = _buffer.Slice(_position, count);
        _position += count;
        return result;
    }

    /// <summary>Reads a big-endian 16-bit integer.</summary>
    public ushort ReadUInt16() => BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(sizeof(ushort)));

    /// <summary>Reads a big-endian 32-bit integer.</summary>
    public uint ReadUInt32() => BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(sizeof(uint)));

    /// <summary>Reads a big-endian 64-bit integer.</summary>
    public ulong ReadUInt64() => BinaryPrimitives.ReadUInt64BigEndian(ReadBytes(sizeof(ulong)));

    /// <summary>Reads an unsigned LEB128 variable-length integer.</summary>
    public ulong ReadVarInt()
    {
        ulong result = 0;
        var shift = 0;

        while (true)
        {
            if (shift > 63)
            {
                throw new IrohProtocolException("Varint is longer than 64 bits.");
            }

            var b = ReadByte();
            result |= (ulong)(b & 0x7f) << shift;
            if ((b & 0x80) == 0)
            {
                return result;
            }

            shift += 7;
        }
    }

    /// <summary>Reads a length-prefixed byte string, rejecting lengths beyond the buffer.</summary>
    public ReadOnlySpan<byte> ReadByteString()
    {
        var length = ReadVarInt();
        if (length > (ulong)Remaining)
        {
            throw new IrohProtocolException(
                $"Byte string claims {length} bytes but only {Remaining} remain.");
        }

        return ReadBytes((int)length);
    }

    /// <summary>Reads a length-prefixed UTF-8 string.</summary>
    public string ReadString() => Encoding.UTF8.GetString(ReadByteString());

    /// <summary>Reads a 32-byte endpoint identity.</summary>
    public EndpointId ReadEndpointId() => new(ReadBytes(EndpointId.Size));

    /// <summary>Reads an IP endpoint written by <see cref="BufferWriter.WriteIPEndPoint"/>.</summary>
    public IPEndPoint ReadIPEndPoint()
    {
        var addressLength = ReadByte();
        if (addressLength is not (4 or 16))
        {
            throw new IrohProtocolException($"Unexpected ip address length {addressLength}.");
        }

        var address = new IPAddress(ReadBytes(addressLength));
        var port = ReadUInt16();
        return new IPEndPoint(address, port);
    }

    private readonly void EnsureAvailable(int count)
    {
        if (count > Remaining)
        {
            throw new IrohProtocolException($"Truncated message: needed {count} bytes, {Remaining} remain.");
        }
    }
}
