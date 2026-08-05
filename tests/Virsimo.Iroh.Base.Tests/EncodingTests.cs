using System.Net;
using System.Security.Cryptography;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Base.Coding;
using Xunit;

namespace Virsimo.Iroh.Base.Tests;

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

public class Base32Tests
{
    [Fact]
    public void RoundTripsArbitraryData()
    {
        for (var length = 0; length < 70; length++)
        {
            var data = RandomNumberGenerator.GetBytes(length);
            Assert.Equal(data, Base32.Decode(Base32.EncodeLower(data)));
            Assert.Equal(data, Base32.Decode(Base32.Encode(data)));
        }
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("f", "my")]
    [InlineData("fo", "mzxq")]
    [InlineData("foo", "mzxw6")]
    [InlineData("foob", "mzxw6yq")]
    [InlineData("fooba", "mzxw6ytb")]
    [InlineData("foobar", "mzxw6ytboi")]
    public void MatchesTheRfc4648TestVectors(string input, string expected)
    {
        // RFC 4648 section 10, minus the padding data_encoding's BASE32_NOPAD leaves off.
        Assert.Equal(expected, Base32.EncodeLower(System.Text.Encoding.ASCII.GetBytes(input)));
        Assert.Equal(System.Text.Encoding.ASCII.GetBytes(input), Base32.Decode(expected));
    }

    [Fact]
    public void RejectsLengthsNoEncoderProduces()
    {
        // 1, 3 and 6 characters past a group boundary cannot come from a whole number of bytes.
        Assert.False(Base32.TryDecode("a", out _));
        Assert.False(Base32.TryDecode("abc", out _));
        Assert.False(Base32.TryDecode("abcdef", out _));
    }

    [Fact]
    public void RejectsCharactersOutsideTheAlphabet()
    {
        Assert.False(Base32.TryDecode("0189", out _));
        Assert.Throws<FormatException>(() => Base32.Decode("not valid!"));
    }
}

public class EndpointIdTests
{
    /// <summary>The key iroh's own ticket test uses, so the vectors here line up with theirs.</summary>
    internal const string SampleHex = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";

    [Fact]
    public void RendersAsLowercaseHex()
    {
        var endpointId = EndpointId.Parse(SampleHex);

        Assert.Equal(SampleHex, endpointId.ToString());
        Assert.Equal(EndpointId.StringLength, endpointId.ToString().Length);
    }

    [Fact]
    public void ParsesTheBase32FormToo()
    {
        // iroh's `FromStr` takes either, telling them apart by length alone.
        var endpointId = EndpointId.Parse(SampleHex);
        var base32 = endpointId.ToBase32String();

        Assert.Equal(EndpointId.Base32StringLength, base32.Length);
        Assert.Equal(endpointId, EndpointId.Parse(base32));
        Assert.Equal(endpointId, EndpointId.Parse(base32.ToUpperInvariant()));
    }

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
        Assert.False(EndpointId.TryParse(new string('z', EndpointId.StringLength), out _));
        Assert.False(EndpointId.TryParse(new string('a', EndpointId.StringLength + 1), out _));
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
    public void KeepsTheUrlItWasGiven()
    {
        // The url goes on the wire as text, so normalizing it here would change the bytes of every
        // ticket that carries it.
        var url = new RelayUrl("https://relay.example.com./");

        Assert.Equal("relay.example.com.", url.Host);
        Assert.Equal("https://relay.example.com./", url.ToString());
    }

    [Fact]
    public void OffersATrailingDotFreeHostForTls()
    {
        // n0-computer/iroh#4448: a trailing-dot host is legal DNS but breaks Windows certificate
        // verification, so the TLS stack gets the trimmed form.
        var url = new RelayUrl("https://relay.example.com./");

        Assert.Equal("relay.example.com", url.TlsHost);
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
    public void EndpointTicketMatchesIrohsBytes()
    {
        // The vector from iroh-tickets' own `test_ticket_base32`. Every byte of it is the format:
        // a variant index, the endpoint id, then the sorted transport addresses.
        var address = EndpointAddr.FromParts(
            EndpointId.Parse(EndpointIdTests.SampleHex),
            [
                TransportAddr.FromIp(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 1024)),
                TransportAddr.FromRelay(new RelayUrl("http://derp.me./")),
            ]);

        var expected = Convert.FromHexString(
            "00" +                                                                 // ticket variant
            "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6" +   // endpoint id
            "02" +                                                                 // two addresses
            "00" +                                                                 // relay
            "10" + Convert.ToHexString("http://derp.me./"u8) +                     // its url
            "01" +                                                                 // ip
            "00" +                                                                 // v4
            "7f000001" + "8008");                                                  // 127.0.0.1:1024

        var ticket = new EndpointTicket(address);

        Assert.Equal(expected, ticket.EncodeBytes());
        Assert.Equal("endpoint" + Base32.EncodeLower(expected), ticket.EncodeString());
    }

    [Fact]
    public void EndpointTicketSortsAddressesLikeIroh()
    {
        // Relays sort before IP addresses whatever order they are handed over in, because iroh
        // holds them in a set ordered by the enum's variant index.
        var endpointId = EndpointId.Parse(EndpointIdTests.SampleHex);
        var relay = TransportAddr.FromRelay(new RelayUrl("http://derp.me./"));
        var ip = TransportAddr.FromIp(new IPEndPoint(IPAddress.Loopback, 1024));

        var oneWay = EndpointAddr.FromParts(endpointId, [relay, ip]);
        var theOther = EndpointAddr.FromParts(endpointId, [ip, relay]);

        Assert.Equal(oneWay.Addresses, theOther.Addresses);
        Assert.IsType<TransportAddr.Relay>(oneWay.Addresses[0]);
    }

    [Fact]
    public void EndpointTicketDropsDuplicateAddresses()
    {
        var endpointId = EndpointId.Parse(EndpointIdTests.SampleHex);
        var address = EndpointAddr.FromParts(
            endpointId,
            [
                TransportAddr.FromIp(new IPEndPoint(IPAddress.Loopback, 1024)),
                TransportAddr.FromIp(new IPEndPoint(IPAddress.Loopback, 1024)),
            ]);

        Assert.Single(address.Addresses);
    }

    [Fact]
    public void EndpointTicketRoundTrips()
    {
        var address = new EndpointAddr(
            SecretKey.Generate().PublicKey,
            [new IPEndPoint(IPAddress.Parse("192.0.2.10"), 4433), new IPEndPoint(IPAddress.IPv6Loopback, 9999)],
            new RelayUrl("https://relay.example.com"));

        var text = new EndpointTicket(address).ToString();
        var parsed = EndpointTicket.Parse(text);

        Assert.StartsWith(EndpointTicket.TicketKind, text, StringComparison.Ordinal);
        Assert.Equal(address, parsed.Address);
    }

    [Fact]
    public void EndpointTicketCarriesUnknownTransportsThrough()
    {
        // An address for a transport this build does not implement still has to survive being
        // parsed and re-encoded, or relaying a ticket onwards would quietly narrow it.
        var address = EndpointAddr.FromParts(
            EndpointId.Parse(EndpointIdTests.SampleHex),
            [TransportAddr.FromCustom(0xdeadbeef, [1, 2, 3])]);

        var round = EndpointTicket.Parse(new EndpointTicket(address).EncodeString());

        var custom = Assert.IsType<TransportAddr.Custom>(Assert.Single(round.Address.Addresses));
        Assert.Equal(0xdeadbeefu, custom.TransportId);
        Assert.Equal<byte[]>([1, 2, 3], custom.Data.ToArray());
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

public class PostcardTests
{
    [Theory]
    [InlineData(0ul, "00")]
    [InlineData(1ul, "01")]
    [InlineData(127ul, "7f")]
    [InlineData(128ul, "8001")]
    [InlineData(1024ul, "8008")]
    [InlineData(ulong.MaxValue, "ffffffffffffffffff01")]
    public void VarIntsAreLeb128(ulong value, string expected)
    {
        var writer = new PostcardWriter();
        writer.WriteVarUInt(value);

        Assert.Equal(expected, Convert.ToHexStringLower(writer.WrittenSpan));

        var reader = new PostcardReader(writer.WrittenSpan);
        Assert.Equal(value, reader.ReadVarUInt());
        Assert.True(reader.IsAtEnd);
    }

    [Fact]
    public void SocketAddressesAreATaggedIpAndAVarIntPort()
    {
        var writer = new PostcardWriter();
        writer.WriteSocketAddress(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 1024));
        writer.WriteSocketAddress(new IPEndPoint(IPAddress.IPv6Loopback, 1));

        Assert.Equal(
            "00" + "7f000001" + "8008" + "01" + "00000000000000000000000000000001" + "01",
            Convert.ToHexStringLower(writer.WrittenSpan));

        var reader = new PostcardReader(writer.WrittenSpan);
        Assert.Equal(new IPEndPoint(IPAddress.Parse("127.0.0.1"), 1024), reader.ReadSocketAddress());
        Assert.Equal(new IPEndPoint(IPAddress.IPv6Loopback, 1), reader.ReadSocketAddress());
    }

    [Fact]
    public void StringsAndByteStringsAreLengthPrefixed()
    {
        var writer = new PostcardWriter();
        writer.WriteString("hállo");
        writer.WriteByteString([1, 2, 3]);
        writer.WriteOption(false);

        var reader = new PostcardReader(writer.WrittenSpan);
        Assert.Equal("hállo", reader.ReadString());
        Assert.Equal<byte[]>([1, 2, 3], reader.ReadByteString().ToArray());
        Assert.False(reader.ReadOption());
        Assert.True(reader.IsAtEnd);
    }

    [Fact]
    public void ZigZagRoundTripsSignedValues()
    {
        foreach (var value in new long[] { 0, -1, 1, -64, 63, long.MinValue, long.MaxValue })
        {
            var writer = new PostcardWriter();
            writer.WriteVarInt(value);

            var reader = new PostcardReader(writer.WrittenSpan);
            Assert.Equal(value, reader.ReadVarInt());
        }
    }

    [Fact]
    public void TruncatedInputThrowsProtocolException()
    {
        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new PostcardReader([0x80, 0x80]);
            reader.ReadVarUInt();
        });

        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new PostcardReader([0x01]);
            reader.ReadEndpointId();
        });
    }

    [Fact]
    public void OverlongVarIntsAreRejected()
    {
        // Ten continuation bytes cannot be a u64, and a value that does not fit the width the
        // caller asked for is a malformed message rather than a value to truncate.
        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new PostcardReader([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);
            reader.ReadVarUInt();
        });

        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new PostcardReader([0x80, 0x80, 0x08]);
            reader.ReadVarUInt(16);
        });
    }

    [Fact]
    public void LengthsCannotClaimMoreThanRemains()
    {
        // A hostile peer must not be able to make us allocate or over-read by lying about a length.
        var writer = new PostcardWriter();
        writer.WriteVarUInt(1_000_000);
        writer.WriteRawBytes([1, 2, 3]);

        Assert.Throws<IrohProtocolException>(() =>
        {
            var reader = new PostcardReader(writer.WrittenSpan);
            reader.ReadByteString();
        });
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
