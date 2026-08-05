using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Virsimo.Iroh.Base.Coding;

/// <summary>
/// A small append-only binary writer shared by every wire format in iroh-dotnet: relay frames,
/// disco messages, blob requests, gossip messages and tickets.
/// </summary>
public sealed class BufferWriter
{
    private readonly ArrayBufferWriter<byte> _buffer;

    /// <summary>Creates a writer.</summary>
    public BufferWriter(int initialCapacity = 256) => _buffer = new ArrayBufferWriter<byte>(initialCapacity);

    /// <summary>Number of bytes written so far.</summary>
    public int Length => _buffer.WrittenCount;

    /// <summary>The bytes written so far.</summary>
    public ReadOnlySpan<byte> WrittenSpan => _buffer.WrittenSpan;

    /// <summary>Copies the written bytes into a new array.</summary>
    public byte[] ToArray() => _buffer.WrittenSpan.ToArray();

    /// <summary>Writes a single byte.</summary>
    public void WriteByte(byte value)
    {
        var span = _buffer.GetSpan(1);
        span[0] = value;
        _buffer.Advance(1);
    }

    /// <summary>Writes raw bytes with no length prefix.</summary>
    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        if (value.IsEmpty)
        {
            return;
        }

        var span = _buffer.GetSpan(value.Length);
        value.CopyTo(span);
        _buffer.Advance(value.Length);
    }

    /// <summary>Writes a big-endian 16-bit integer.</summary>
    public void WriteUInt16(ushort value)
    {
        var span = _buffer.GetSpan(sizeof(ushort));
        BinaryPrimitives.WriteUInt16BigEndian(span, value);
        _buffer.Advance(sizeof(ushort));
    }

    /// <summary>Writes a big-endian 32-bit integer.</summary>
    public void WriteUInt32(uint value)
    {
        var span = _buffer.GetSpan(sizeof(uint));
        BinaryPrimitives.WriteUInt32BigEndian(span, value);
        _buffer.Advance(sizeof(uint));
    }

    /// <summary>Writes a big-endian 64-bit integer.</summary>
    public void WriteUInt64(ulong value)
    {
        var span = _buffer.GetSpan(sizeof(ulong));
        BinaryPrimitives.WriteUInt64BigEndian(span, value);
        _buffer.Advance(sizeof(ulong));
    }

    /// <summary>Writes an unsigned LEB128 variable-length integer.</summary>
    public void WriteVarInt(ulong value)
    {
        while (value >= 0x80)
        {
            WriteByte((byte)(value | 0x80));
            value >>= 7;
        }

        WriteByte((byte)value);
    }

    /// <summary>Writes a length-prefixed byte string.</summary>
    public void WriteByteString(ReadOnlySpan<byte> value)
    {
        WriteVarInt((ulong)value.Length);
        WriteBytes(value);
    }

    /// <summary>Writes a length-prefixed UTF-8 string.</summary>
    public void WriteString(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var byteCount = Encoding.UTF8.GetByteCount(value);
        WriteVarInt((ulong)byteCount);
        var span = _buffer.GetSpan(byteCount);
        Encoding.UTF8.GetBytes(value, span);
        _buffer.Advance(byteCount);
    }

    /// <summary>Writes an endpoint identity as its 32 raw bytes.</summary>
    public void WriteEndpointId(EndpointId value) => WriteBytes(value.Span);

    /// <summary>Writes an IP endpoint as a tagged address plus port.</summary>
    public void WriteIPEndPoint(IPEndPoint value)
    {
        ArgumentNullException.ThrowIfNull(value);

        Span<byte> address = stackalloc byte[16];
        if (!value.Address.TryWriteBytes(address, out var written))
        {
            throw new IrohProtocolException($"Could not encode address '{value.Address}'.");
        }

        WriteByte((byte)written);
        WriteBytes(address[..written]);
        WriteUInt16((ushort)value.Port);
    }
}
