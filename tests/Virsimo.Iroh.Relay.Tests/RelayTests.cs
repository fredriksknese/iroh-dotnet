using System.Net;
using System.Net.WebSockets;
using System.Text;
using Virsimo.Iroh.Base;
using Xunit;

namespace Virsimo.Iroh.Relay.Tests;

public class RelayServerTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ClientsAuthenticateAndForwardPackets()
    {
        await using var relay = await TestRelay.StartAsync();

        var alice = SecretKey.Generate();
        var bob = SecretKey.Generate();

        await using var aliceClient = RelayClient.Start(relay.Url, alice);
        await using var bobClient = RelayClient.Start(relay.Url, bob);

        await aliceClient.WaitUntilConnectedAsync(Ct);
        await bobClient.WaitUntilConnectedAsync(Ct);

        Assert.Equal(RelayProtocolVersion.V2, aliceClient.Version);
        Assert.True(aliceClient.Send(bob.PublicKey, "hello bob"u8));

        var packet = await bobClient.Packets.ReadAsync(Ct);

        Assert.Equal(alice.PublicKey, packet.Source);
        Assert.Equal("hello bob", Encoding.UTF8.GetString(packet.Payload.Span));
        Assert.Equal(2, relay.Server.Metrics.ClientsAccepted);
        Assert.Equal(1, relay.Server.Metrics.PacketsForwarded);
    }

    [Fact]
    public async Task ABatchKeepsItsEcnMarkingAndSegmentSize()
    {
        // A relay must not normalize what it forwards: the batch a peer sent is the batch the
        // destination has to be able to take apart again.
        await using var relay = await TestRelay.StartAsync();

        var alice = SecretKey.Generate();
        var bob = SecretKey.Generate();

        await using var aliceClient = RelayClient.Start(relay.Url, alice);
        await using var bobClient = RelayClient.Start(relay.Url, bob);
        await aliceClient.WaitUntilConnectedAsync(Ct);
        await bobClient.WaitUntilConnectedAsync(Ct);

        Assert.True(aliceClient.Send(bob.PublicKey, new RelayDatagrams(0x03, 6, "abcdefghij"u8.ToArray())));

        var packet = await bobClient.Packets.ReadAsync(Ct);

        Assert.Equal(0x03, packet.Datagrams.Ecn);
        Assert.Equal(6, packet.Datagrams.SegmentSize);
        Assert.Equal("abcdefghij"u8.ToArray(), packet.Payload.ToArray());
    }

    [Fact]
    public async Task APingIsAnsweredWithItsOwnPayload()
    {
        await using var relay = await TestRelay.StartAsync();
        await using var client = await RawRelayConnection.ConnectAsync(relay.Url, SecretKey.Generate(), Ct);

        var payload = "pingpong"u8.ToArray();
        await client.SendAsync(RelayFrame.EncodePing(RelayFrameType.Ping, payload), Ct);

        var pong = await client.ReceiveFrameAsync(RelayFrameType.Pong, Ct);

        Assert.Equal(payload, pong.PingPayload.ToArray());
    }

    [Fact]
    public async Task ABadSignatureIsDenied()
    {
        await using var relay = await TestRelay.StartAsync();
        await using var connection = await RawRelayConnection.OpenAsync(relay.Url, Ct);

        var challenge = RelayHandshake.Decode(await connection.ReceiveAsync(Ct));
        Assert.Equal(RelayFrameType.ServerChallenge, challenge.Type);

        // Valid Ed25519 over the wrong message: signing the challenge itself rather than the key
        // derived from it is exactly the mistake the domain separation is there to catch.
        var impostor = SecretKey.Generate();
        await connection.SendAsync(
            RelayHandshake.EncodeClientAuth(impostor.PublicKey, impostor.Sign(challenge.Payload.Span)),
            Ct);

        var denial = RelayHandshake.Decode(await connection.ReceiveAsync(Ct));

        Assert.Equal(RelayFrameType.ServerDeniesAuth, denial.Type);
        Assert.Equal("signature invalid", denial.Reason);
        Assert.False(relay.Server.IsConnected(impostor.PublicKey));

        // The denial reaches the client before the server has finished tearing the connection down.
        await WaitForAsync(() => relay.Server.Metrics.ClientsRejected == 1);
    }

    [Fact]
    public async Task PacketsForAnAbsentEndpointAreDropped()
    {
        // iroh only reports EndpointGone for an endpoint that was here and left, so a packet for
        // someone who was never connected is counted and discarded rather than answered.
        await using var relay = await TestRelay.StartAsync();
        await using var client = RelayClient.Start(relay.Url, SecretKey.Generate());
        await client.WaitUntilConnectedAsync(Ct);

        client.Send(SecretKey.Generate().PublicKey, "nobody home"u8);

        await WaitForAsync(() => relay.Server.Metrics.PacketsUndeliverable == 1);
        Assert.Equal(0, relay.Server.Metrics.PacketsForwarded);
    }

    [Fact]
    public async Task APeerLearnsWhenSomeoneItHeardFromLeaves()
    {
        await using var relay = await TestRelay.StartAsync();

        var alice = SecretKey.Generate();
        var bob = SecretKey.Generate();

        var aliceConnection = await RawRelayConnection.ConnectAsync(relay.Url, alice, Ct);
        await using var bobConnection = await RawRelayConnection.ConnectAsync(relay.Url, bob, Ct);

        await aliceConnection.SendAsync(
            RelayFrame.EncodeClientToRelayDatagrams(bob.PublicKey, new RelayDatagrams("hi bob"u8.ToArray())),
            Ct);

        var delivered = await bobConnection.ReceiveFrameAsync(RelayFrameType.RelayToClientDatagram, Ct);
        Assert.Equal(alice.PublicKey, delivered.EndpointId);

        await aliceConnection.DisposeAsync();

        var gone = await bobConnection.ReceiveFrameAsync(RelayFrameType.EndpointGone, Ct);
        Assert.Equal(alice.PublicKey, gone.EndpointId);
    }

    [Fact]
    public async Task ASecondConnectionForTheSameIdentityDeactivatesTheFirst()
    {
        // Deactivated rather than closed: a client that reconnected after a network change may
        // still be reading on the old connection, and it is promoted back if the new one goes.
        await using var relay = await TestRelay.StartAsync();

        var key = SecretKey.Generate();
        await using var first = await RawRelayConnection.ConnectAsync(relay.Url, key, Ct);
        var second = await RawRelayConnection.ConnectAsync(relay.Url, key, Ct);

        var displaced = await first.ReceiveFrameAsync(RelayFrameType.Status, Ct);
        Assert.Equal(RelayStatus.SameEndpointIdConnected, displaced.Status);

        await second.DisposeAsync();

        var restored = await first.ReceiveFrameAsync(RelayFrameType.Status, Ct);
        Assert.Equal(RelayStatus.Healthy, restored.Status);
        Assert.True(relay.Server.IsConnected(key.PublicKey));
    }

    [Theory]
    [InlineData("iroh-relay-v2", "iroh-relay-v1")]
    [InlineData("iroh-relay-v1", "iroh-relay-v2")]
    [InlineData("baz", "iroh-relay-v1", "iroh-relay-v2", "boo")]
    [InlineData("foo", "iroh-relay-v2", "bar")]
    public async Task TheServerNegotiatesTheNewestVersionOffered(params string[] offered)
    {
        await using var relay = await TestRelay.StartAsync();
        await using var connection = await RawRelayConnection.OpenAsync(relay.Url, Ct, offered);

        Assert.Equal(RelayProtocolVersion.V2, connection.Version);
    }

    [Fact]
    public async Task AVersionOnlyV1SpeakersOfferIsHonoured()
    {
        await using var relay = await TestRelay.StartAsync();
        await using var connection = await RawRelayConnection.ConnectAsync(
            relay.Url,
            SecretKey.Generate(),
            Ct,
            "iroh-relay-v1");

        Assert.Equal(RelayProtocolVersion.V1, connection.Version);
    }

    [Fact]
    public async Task AConnectionOfferingNoKnownVersionIsRefused()
    {
        await using var relay = await TestRelay.StartAsync();

        await Assert.ThrowsAsync<WebSocketException>(
            () => RawRelayConnection.OpenAsync(relay.Url, Ct, "something-else"));
    }

    [Fact]
    public async Task TheProbePathAnswers()
    {
        await using var relay = await TestRelay.StartAsync();
        using var http = new HttpClient();

        var response = await http.GetAsync(new Uri(relay.Url.Uri, RelayProtocol.ProbePath), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("*", Assert.Single(response.Headers.GetValues("Access-Control-Allow-Origin")));
    }

    [Fact]
    public async Task ARateLimitedClientIsThrottledAndCounted()
    {
        // n0-computer/iroh#4453: an operator needs to know what fraction of connections hits the
        // limit before turning it on for a public relay. iroh's protocol has no frame that tells
        // the client, so the counter is the only signal there is.
        await using var relay = await TestRelay.StartAsync(new RelayServerOptions
        {
            ClientReceiveBytesPerSecond = 1024,
            ClientReceiveBurstBytes = 2048,
        });

        var sender = SecretKey.Generate();
        var receiver = SecretKey.Generate();

        await using var senderClient = RelayClient.Start(relay.Url, sender);
        await using var receiverClient = RelayClient.Start(relay.Url, receiver);
        await senderClient.WaitUntilConnectedAsync(Ct);
        await receiverClient.WaitUntilConnectedAsync(Ct);

        var payload = new byte[4096];
        for (var i = 0; i < 4; i++)
        {
            senderClient.Send(receiver.PublicKey, payload);
        }

        await WaitForAsync(() => relay.Server.Metrics.ClientsRateLimited > 0);
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!condition() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(condition(), "The condition did not become true in time.");
    }
}

// The tests that drove an Endpoint through this relay have gone.
//
// The transport is iroh's now and brings its own relay client, so this repo's RelayClient is no
// longer what an Endpoint relays through; it is kept because it exercises the server from the other
// side of the same wire protocol. What the server speaks is iroh's relay protocol, checked frame by
// frame against iroh-relay 1.0.3's own byte vectors in RelayWireFormatTests.
