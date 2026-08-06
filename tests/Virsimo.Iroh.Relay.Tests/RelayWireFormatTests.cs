using System.Text;
using Virsimo.Iroh.Base;
using Xunit;

namespace Virsimo.Iroh.Relay.Tests;

/// <summary>
/// The variable-length integer encoding relay frame types use, against the worked examples in
/// RFC 9000 appendix A.1.
/// </summary>
public class QuicVarIntTests
{
    [Theory]
    [InlineData("c2197c5eff14e88c", 151288809941952652UL)]
    [InlineData("9d7f3e7d", 494878333UL)]
    [InlineData("7bbd", 15293UL)]
    [InlineData("25", 37UL)]
    public void RfcExamplesDecode(string hex, ulong expected)
    {
        var value = QuicVarInt.Read(Convert.FromHexString(hex), out var read);

        Assert.Equal(expected, value);
        Assert.Equal(hex.Length / 2, read);
    }

    [Theory]
    [InlineData(151288809941952652UL, "c2197c5eff14e88c")]
    [InlineData(494878333UL, "9d7f3e7d")]
    [InlineData(15293UL, "7bbd")]
    [InlineData(37UL, "25")]
    public void RfcExamplesEncode(ulong value, string expected)
    {
        var buffer = new byte[8];
        var written = QuicVarInt.Write(buffer, value);

        Assert.Equal(expected, Convert.ToHexString(buffer.AsSpan(0, written)).ToLowerInvariant());
        Assert.Equal(written, QuicVarInt.EncodedLength(value));
    }

    [Fact]
    public void NonMinimalEncodingsAreAccepted()
    {
        // RFC 9000 allows it and the reader on the other end of this protocol accepts it, so 37
        // arriving in two bytes has to decode rather than fail.
        Assert.Equal(37UL, QuicVarInt.Read(Convert.FromHexString("4025"), out var read));
        Assert.Equal(2, read);
    }

    [Fact]
    public void TruncationIsRejectedRatherThanRead()
    {
        var truncated = Convert.FromHexString("9d7f");

        Assert.Throws<IrohProtocolException>(() => { _ = QuicVarInt.Read([], out _); });
        Assert.Throws<IrohProtocolException>(() => { _ = QuicVarInt.Read(truncated, out _); });
    }
}

/// <summary>
/// Relay frames against the byte vectors in iroh-relay 1.0.3's own
/// <c>test_relay_client_frames_snapshot</c> and <c>test_client_relay_frames_snapshot</c>.
/// </summary>
public class RelayFrameVectorTests
{
    /// <summary>The key those snapshots are taken with.</summary>
    private static SecretKey SnapshotKey => SecretKey.FromBytes(Enumerable.Repeat((byte)42, 32).ToArray());

    /// <summary>Its identity, as it appears inside every snapshot below.</summary>
    private const string SnapshotKeyHex =
        "197f6b23e16c8532c6abc838facd5ea7" +
        "89be0c76b2920334039bfa8b3d368d61";

    private const string HelloWorldHex = "48656c6c6f20576f726c6421";

    [Fact]
    public void TheSnapshotKeyDerivesTheSnapshotIdentity()
    {
        // Everything below embeds this identity, so if Ed25519 disagreed with iroh here every
        // other vector would fail for a reason that had nothing to do with framing.
        Assert.Equal(SnapshotKeyHex, Hex(SnapshotKey.PublicKey.Span));
    }

    [Fact]
    public void EndpointGoneMatchesTheSnapshot()
    {
        Assert.Equal(
            "08" + SnapshotKeyHex,
            Hex(RelayFrame.EncodeEndpointGone(SnapshotKey.PublicKey)));
    }

    [Fact]
    public void PingAndPongMatchTheSnapshot()
    {
        var payload = Enumerable.Repeat((byte)42, 8).ToArray();

        Assert.Equal("092a2a2a2a2a2a2a2a", Hex(RelayFrame.EncodePing(RelayFrameType.Ping, payload)));
        Assert.Equal("0a2a2a2a2a2a2a2a2a", Hex(RelayFrame.EncodePing(RelayFrameType.Pong, payload)));
    }

    [Fact]
    public void StatusMatchesTheSnapshot()
    {
        Assert.Equal("0d01", Hex(RelayFrame.EncodeStatus(RelayStatus.SameEndpointIdConnected)));
    }

    [Fact]
    public void HealthMatchesTheSnapshot()
    {
        Assert.Equal(
            "0b" + Hex(Encoding.UTF8.GetBytes("Hello? Yes this is dog.")),
            Hex(RelayFrame.EncodeHealth("Hello? Yes this is dog.")));
    }

    [Fact]
    public void RestartingMatchesTheSnapshot()
    {
        Assert.Equal(
            "0c0000000a00000014",
            Hex(RelayFrame.EncodeRestarting(TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(20))));
    }

    [Fact]
    public void RelayToClientDatagramMatchesTheSnapshot()
    {
        // ECN 0x03 is Ce; a single datagram carries no segment size, and the frame type says so.
        var datagrams = new RelayDatagrams(0x03, 0, "Hello World!"u8.ToArray());

        Assert.Equal(
            "06" + SnapshotKeyHex + "03" + HelloWorldHex,
            Hex(RelayFrame.EncodeRelayToClientDatagrams(SnapshotKey.PublicKey, datagrams)));
    }

    [Fact]
    public void RelayToClientDatagramBatchMatchesTheSnapshot()
    {
        var datagrams = new RelayDatagrams(0x03, 6, "Hello World!"u8.ToArray());

        Assert.Equal(
            "07" + SnapshotKeyHex + "03" + "0006" + HelloWorldHex,
            Hex(RelayFrame.EncodeRelayToClientDatagrams(SnapshotKey.PublicKey, datagrams)));
    }

    [Fact]
    public void ClientToRelayDatagramMatchesTheSnapshot()
    {
        var datagrams = new RelayDatagrams(0x03, 0, "Hello World!"u8.ToArray());

        Assert.Equal(
            "04" + SnapshotKeyHex + "03" + HelloWorldHex,
            Hex(RelayFrame.EncodeClientToRelayDatagrams(SnapshotKey.PublicKey, datagrams)));
    }

    [Fact]
    public void ClientToRelayDatagramBatchMatchesTheSnapshot()
    {
        var datagrams = new RelayDatagrams(0x03, 6, "Hello World!"u8.ToArray());

        Assert.Equal(
            "05" + SnapshotKeyHex + "03" + "0006" + HelloWorldHex,
            Hex(RelayFrame.EncodeClientToRelayDatagrams(SnapshotKey.PublicKey, datagrams)));
    }

    [Fact]
    public void ADatagramFrameLengthMatchesIrohsRateLimiterVector()
    {
        // iroh's rate limit test asserts this frame is exactly 50 bytes: a frame type, an identity,
        // an ECN byte and sixteen bytes of payload.
        var frame = RelayFrame.EncodeClientToRelayDatagrams(
            SnapshotKey.PublicKey,
            new RelayDatagrams("hello world!!!!!"u8.ToArray()));

        Assert.Equal(50, frame.Length);
    }

    [Fact]
    public void EveryRelayFrameRoundTrips()
    {
        var batch = new RelayDatagrams(0x03, 6, "Hello World!"u8.ToArray());

        var toClient = RelayFrame.DecodeFromRelay(
            RelayFrame.EncodeRelayToClientDatagrams(SnapshotKey.PublicKey, batch),
            RelayProtocolVersion.V2);
        Assert.Equal(RelayFrameType.RelayToClientDatagramBatch, toClient.Type);
        Assert.Equal(SnapshotKey.PublicKey, toClient.EndpointId);
        Assert.Equal(batch.Ecn, toClient.Datagrams.Ecn);
        Assert.Equal(batch.SegmentSize, toClient.Datagrams.SegmentSize);
        Assert.Equal(batch.Contents.ToArray(), toClient.Datagrams.Contents.ToArray());

        var toRelay = RelayFrame.DecodeFromClient(
            RelayFrame.EncodeClientToRelayDatagrams(SnapshotKey.PublicKey, new RelayDatagrams("hi"u8.ToArray())));
        Assert.Equal(RelayFrameType.ClientToRelayDatagram, toRelay.Type);
        Assert.Equal(0, toRelay.Datagrams.SegmentSize);
        Assert.Equal("hi", Encoding.UTF8.GetString(toRelay.Datagrams.Contents.Span));

        var gone = RelayFrame.DecodeFromRelay(
            RelayFrame.EncodeEndpointGone(SnapshotKey.PublicKey),
            RelayProtocolVersion.V2);
        Assert.Equal(SnapshotKey.PublicKey, gone.EndpointId);

        var restarting = RelayFrame.DecodeFromRelay(
            RelayFrame.EncodeRestarting(TimeSpan.FromMilliseconds(10), TimeSpan.FromMilliseconds(20)),
            RelayProtocolVersion.V2);
        Assert.Equal(TimeSpan.FromMilliseconds(10), restarting.ReconnectIn);
        Assert.Equal(TimeSpan.FromMilliseconds(20), restarting.TryFor);
    }

    [Fact]
    public void AnUndersizedDatagramFrameIsRejected()
    {
        // A frame that is nothing but its type used to panic upstream when the destination identity
        // was sliced off it.
        foreach (var type in new[] { RelayFrameType.ClientToRelayDatagram, RelayFrameType.ClientToRelayDatagramBatch })
        {
            var truncated = new[] { (byte)type };
            Assert.Throws<IrohProtocolException>(() => { _ = RelayFrame.DecodeFromClient(truncated); });
        }
    }

    [Fact]
    public void FramesRemovedOrAddedByAVersionAreRejectedInTheOther()
    {
        var health = RelayFrame.EncodeHealth("test");
        var status = RelayFrame.EncodeStatus(RelayStatus.SameEndpointIdConnected);

        Assert.Throws<IrohProtocolException>(() => { _ = RelayFrame.DecodeFromRelay(health, RelayProtocolVersion.V2); });
        Assert.Throws<IrohProtocolException>(() => { _ = RelayFrame.DecodeFromRelay(status, RelayProtocolVersion.V1); });

        Assert.Equal(
            RelayFrameType.Health,
            RelayFrame.DecodeFromRelay(health, RelayProtocolVersion.V1).Type);
        Assert.Equal(
            RelayFrameType.Status,
            RelayFrame.DecodeFromRelay(status, RelayProtocolVersion.V2).Type);
    }

    [Fact]
    public void FramesFromTheWrongDirectionAreRejected()
    {
        var toClient = RelayFrame.EncodeRelayToClientDatagrams(
            SnapshotKey.PublicKey,
            new RelayDatagrams("hi"u8.ToArray()));

        var fromClient = new[] { (byte)RelayFrameType.ClientToRelayDatagram };

        Assert.Throws<IrohProtocolException>(() => { _ = RelayFrame.DecodeFromClient(toClient); });
        Assert.Throws<IrohProtocolException>(
            () => { _ = RelayFrame.DecodeFromRelay(fromClient, RelayProtocolVersion.V2); });
    }

    private static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}

/// <summary>
/// The four handshake frames, which are the only relay frames carrying a postcard body.
/// </summary>
public class RelayHandshakeTests
{
    [Fact]
    public void AChallengeIsSixteenBareBytes()
    {
        // `[u8; 16]` is a serde tuple, so postcard writes the bytes with no length in front of them.
        var challenge = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var frame = RelayHandshake.EncodeServerChallenge(challenge);

        Assert.Equal(
            "00000102030405060708090a0b0c0d0e0f",
            Convert.ToHexString(frame).ToLowerInvariant());
        Assert.Equal(challenge, RelayHandshake.Decode(frame).Payload.ToArray());
    }

    [Fact]
    public void ClientAuthLengthPrefixesItsSignatureButNotItsKey()
    {
        // The public key is `[u8; 32]` and goes on bare; the signature is a `serde_bytes` field and
        // so is preceded by its length, 0x40. Getting these two the same way round is the mistake
        // this layout invites.
        var key = SecretKey.Generate();
        var signature = key.Sign("anything"u8);
        var frame = RelayHandshake.EncodeClientAuth(key.PublicKey, signature);

        Assert.Equal(1 + 32 + 1 + 64, frame.Length);
        Assert.Equal((byte)RelayFrameType.ClientAuth, frame[0]);
        Assert.Equal(key.PublicKey.ToArray(), frame[1..33]);
        Assert.Equal(0x40, frame[33]);
        Assert.Equal(signature, frame[34..]);

        var decoded = RelayHandshake.Decode(frame);
        Assert.Equal(RelayFrameType.ClientAuth, decoded.Type);
        Assert.Equal(key.PublicKey, decoded.EndpointId);
        Assert.Equal(signature, decoded.Payload.ToArray());
    }

    [Fact]
    public void ConfirmationIsNothingButItsFrameType()
    {
        // `ServerConfirmsAuth` is a unit struct, and postcard writes a unit struct as no bytes.
        Assert.Equal<byte[]>([(byte)RelayFrameType.ServerConfirmsAuth], RelayHandshake.EncodeServerConfirmsAuth());
        Assert.Equal(
            RelayFrameType.ServerConfirmsAuth,
            RelayHandshake.Decode(RelayHandshake.EncodeServerConfirmsAuth()).Type);
    }

    [Fact]
    public void DenialCarriesAPostcardString()
    {
        var frame = RelayHandshake.EncodeServerDeniesAuth("signature invalid");

        Assert.Equal((byte)RelayFrameType.ServerDeniesAuth, frame[0]);
        Assert.Equal(17, frame[1]);
        Assert.Equal("signature invalid", RelayHandshake.Decode(frame).Reason);
    }

    [Fact]
    public void WhatIsSignedIsAKeyDerivedFromTheChallenge()
    {
        // Signing the challenge itself would let a relay that chose it maliciously walk away with a
        // signature over bytes of its choosing.
        var challenge = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
        var expected = Blake3.DeriveKey(RelayProtocol.ChallengeSignatureContext, challenge);

        Assert.Equal(expected, RelayProtocol.ChallengeMessageToSign(challenge));
        Assert.NotEqual(challenge, RelayProtocol.ChallengeMessageToSign(challenge));

        var key = SecretKey.Generate();
        Assert.True(
            RelayHandshake.VerifyChallenge(
                key.PublicKey,
                challenge,
                RelayHandshake.SignChallenge(key, challenge)));

        // A signature over the raw challenge must not pass, or the domain separation buys nothing.
        Assert.False(RelayHandshake.VerifyChallenge(key.PublicKey, challenge, key.Sign(challenge)));
    }
}

/// <summary>Sub-protocol negotiation, which is how the relay protocol version is chosen.</summary>
public class RelayVersionTests
{
    [Theory]
    [InlineData("iroh-relay-v2,iroh-relay-v1")]
    [InlineData("iroh-relay-v1,iroh-relay-v2")]
    [InlineData("baz, iroh-relay-v1, iroh-relay-v2, boo")]
    [InlineData("foo, iroh-relay-v2, bar")]
    public void NegotiationPicksTheLatestOffered(string offered)
    {
        Assert.Equal(RelayProtocolVersion.V2, RelayProtocol.Negotiate(offered.Split(',')));
    }

    [Fact]
    public void NegotiationFallsBackAndGivesUp()
    {
        Assert.Equal(RelayProtocolVersion.V1, RelayProtocol.Negotiate(["iroh-relay-v1"]));
        Assert.Null(RelayProtocol.Negotiate(["foo", "bar"]));
        Assert.Null(RelayProtocol.Negotiate([]));
    }

    [Fact]
    public void TheHeaderOffersTheNewestFirst()
    {
        Assert.Equal("iroh-relay-v2, iroh-relay-v1", RelayProtocol.SupportedVersionsHeader);
    }

    [Fact]
    public void WebSocketUriUsesTheTlsHost()
    {
        // The url keeps its trailing dot so that it encodes the way iroh encodes it; the name
        // handed to TLS does not, because Windows rejects the mismatch.
        var uri = RelayProtocol.ToWebSocketUri(new RelayUrl("https://relay.example.com./"));

        Assert.Equal("wss", uri.Scheme);
        Assert.Equal("relay.example.com", uri.Host);
        Assert.Equal(RelayProtocol.RelayPath, uri.AbsolutePath);
    }
}
