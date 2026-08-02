using System.Net;
using System.Security.Cryptography;
using Iroh.Base;
using Iroh.Base.Coding;
using Xunit;

namespace Iroh.Base.Tests;

public class ZBase32Tests
{
    [Fact]
    public void RoundTripsArbitraryData()
    {
        for (var length = 0; length < 70; length++)
        {
            var data = RandomNumberGenerator.GetBytes(length);
            var encoded = ZBase32.Encode(data);
            Assert.Equal(data, ZBase32.Decode(encoded));
        }
    }

    [Fact]
    public void RejectsCharactersOutsideTheAlphabet()
    {
        // 'l', 'v', '2' and '0' are deliberately absent from the z-base-32 alphabet.
        Assert.False(ZBase32.TryDecode("lvv2", out _));
        Assert.False(ZBase32.TryDecode("0000", out _));
        Assert.Throws<FormatException>(() => ZBase32.Decode("not valid!"));
    }

    [Fact]
    public void RejectsNonZeroPaddingBits()
    {
        // "yy" decodes to a single byte plus two leftover bits; those must be zero, so an encoding
        // whose final character carries information cannot round-trip and must be rejected.
        var encoded = ZBase32.Encode([0x00]);
        Assert.True(ZBase32.TryDecode(encoded, out _));
        Assert.False(ZBase32.TryDecode("yb", out _));
    }
}

public class EndpointIdTests
{
    [Fact]
    public void RoundTripsThroughText()
    {
        var key = SecretKey.Generate();
        var text = key.PublicKey.ToString();

        Assert.Equal(EndpointId.StringLength, text.Length);
        Assert.Equal(key.PublicKey, EndpointId.Parse(text));
    }

    [Fact]
    public void RejectsMalformedText()
    {
        Assert.False(EndpointId.TryParse("", out _));
        Assert.False(EndpointId.TryParse("too-short", out _));
        Assert.False(EndpointId.TryParse(new string('y', EndpointId.StringLength + 1), out _));
    }

    [Fact]
    public void EqualityIsByValue()
    {
        var key = SecretKey.Generate();
        var copy = new EndpointId(key.PublicKey.ToArray());

        Assert.Equal(key.PublicKey, copy);
        Assert.True(key.PublicKey == copy);
        Assert.Equal(key.PublicKey.GetHashCode(), copy.GetHashCode());
        Assert.NotEqual(key.PublicKey, SecretKey.Generate().PublicKey);
    }
}

public class SecretKeyTests
{
    [Fact]
    public void SignaturesVerifyAgainstThePublicKey()
    {
        var key = SecretKey.Generate();
        var message = "hello iroh"u8.ToArray();

        var signature = key.Sign(message);

        Assert.True(key.Scheme.Verify(key.PublicKey.Span, message, signature));
        Assert.False(key.Scheme.Verify(SecretKey.Generate().PublicKey.Span, message, signature));

        message[0] ^= 0xff;
        Assert.False(key.Scheme.Verify(key.PublicKey.Span, message, signature));
    }

    [Fact]
    public void RoundTripsThroughText()
    {
        var key = SecretKey.Generate();
        var restored = SecretKey.Parse(key.ToBase32());

        Assert.Equal(key.PublicKey, restored.PublicKey);
    }

    [Fact]
    public void ToStringDoesNotLeakThePrivateKey()
    {
        var key = SecretKey.Generate();

        Assert.DoesNotContain(key.ToBase32(), key.ToString(), StringComparison.Ordinal);
        Assert.Contains(key.PublicKey.ToString(), key.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoadOrCreateReusesAnExistingKey()
    {
        var path = Path.Combine(Path.GetTempPath(), $"iroh-dotnet-test-{Guid.NewGuid():N}.key");
        try
        {
            var created = await SecretKey.LoadOrCreateAsync(path, cancellationToken: TestContext.Current.CancellationToken);
            var loaded = await SecretKey.LoadOrCreateAsync(path, cancellationToken: TestContext.Current.CancellationToken);

            Assert.Equal(created.PublicKey, loaded.PublicKey);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

public class RelayUrlTests
{
    [Fact]
    public void StripsTrailingDotFromHost()
    {
        // n0-computer/iroh#4448: a trailing-dot host is legal DNS but breaks Windows certificate
        // verification, so it is normalized away at construction.
        var url = new RelayUrl("https://relay.example.com./");

        Assert.Equal("relay.example.com", url.Host);
        Assert.Equal(new RelayUrl("https://relay.example.com/"), url);
    }

    [Fact]
    public void RejectsNonHttpSchemes()
    {
        Assert.False(RelayUrl.TryParse("ftp://relay.example.com", out _));
        Assert.False(RelayUrl.TryParse("relay.example.com", out _));
        Assert.True(RelayUrl.TryParse("http://relay.example.com", out _));
    }
}

public class TicketTests
{
    [Fact]
    public void EndpointTicketRoundTrips()
    {
        var address = new EndpointAddr(
            SecretKey.Generate().PublicKey,
            [new IPEndPoint(IPAddress.Parse("192.0.2.10"), 4433), new IPEndPoint(IPAddress.IPv6Loopback, 9999)],
            new RelayUrl("https://relay.example.com"));

        var text = new EndpointTicket(address).ToString();
        var parsed = EndpointTicket.Parse(text);

        Assert.StartsWith(EndpointTicket.TicketPrefix, text, StringComparison.Ordinal);
        Assert.Equal(address, parsed.Address);
    }

    [Fact]
    public void RejectsCorruptTickets()
    {
        var ticket = new EndpointTicket(new EndpointAddr(SecretKey.Generate().PublicKey)).ToString();

        Assert.False(EndpointTicket.TryParse(ticket[..^4], out _));
        Assert.False(EndpointTicket.TryParse("blob" + ticket, out _));
        Assert.False(EndpointTicket.TryParse("", out _));
    }
}

public class CodingTests
{
    [Fact]
    public void RoundTripsEveryPrimitive()
    {
        var endpointId = SecretKey.Generate().PublicKey;
        var writer = new BufferWriter();
        writer.WriteByte(7);
        writer.WriteUInt16(65535);
        writer.WriteUInt32(uint.MaxValue);
        writer.WriteUInt64(ulong.MaxValue);
        writer.WriteVarInt(300);
        writer.WriteString("hállo");
        writer.WriteByteString([1, 2, 3]);
        writer.WriteEndpointId(endpointId);
        writer.WriteIPEndPoint(new IPEndPoint(IPAddress.Parse("198.51.100.7"), 1234));

        var reader = new BufferReader(writer.WrittenSpan);
        Assert.Equal(7, reader.ReadByte());
        Assert.Equal(65535, reader.ReadUInt16());
        Assert.Equal(uint.MaxValue, reader.ReadUInt32());
        Assert.Equal(ulong.MaxValue, reader.ReadUInt64());
        Assert.Equal(300ul, reader.ReadVarInt());
        Assert.Equal("hállo", reader.ReadString());
        Assert.Equal<byte[]>([1, 2, 3], reader.ReadByteString().ToArray());
        Assert.Equal(endpointId, reader.ReadEndpointId());
        Assert.Equal(new IPEndPoint(IPAddress.Parse("198.51.100.7"), 1234), reader.ReadIPEndPoint());
        Assert.True(reader.IsAtEnd);
    }

    [Fact]
    public void TruncatedInputThrowsProtocolException()
    {
        var writer = new BufferWriter();
        writer.WriteUInt64(1);

        var truncated = writer.ToArray()[..3];

        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new BufferReader(truncated);
            reader.ReadUInt64();
        });
    }

    [Fact]
    public void ByteStringCannotClaimMoreThanRemains()
    {
        // A hostile peer must not be able to make us allocate or over-read by lying about a length.
        var writer = new BufferWriter();
        writer.WriteVarInt(1_000_000);
        writer.WriteBytes([1, 2, 3]);

        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new BufferReader(writer.WrittenSpan);
            reader.ReadByteString();
        });
    }
}
