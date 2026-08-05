using System.Net;
using System.Text;
using Iroh.Base;
using Iroh.Net;
using Xunit;

namespace Iroh.Relay.Tests;

public class RelayProtocolTests
{
    [Fact]
    public void EveryFrameRoundTrips()
    {
        var endpointId = SecretKey.Generate().PublicKey;

        var challenge = RelayFrame.Decode(RelayFrame.EncodeServerChallenge([1, 2, 3]));
        Assert.Equal(RelayFrameType.ServerChallenge, challenge.Type);
        Assert.Equal<byte[]>([1, 2, 3], challenge.Payload.ToArray());

        var clientInfo = RelayFrame.Decode(RelayFrame.EncodeClientInfo(endpointId, [4, 5]));
        Assert.Equal(endpointId, clientInfo.EndpointId);
        Assert.Equal<byte[]>([4, 5], clientInfo.Payload.ToArray());

        var observed = new IPEndPoint(IPAddress.Parse("203.0.113.9"), 5000);
        var serverInfo = RelayFrame.Decode(RelayFrame.EncodeServerInfo(observed));
        Assert.Equal(observed, serverInfo.ObservedAddress);

        var packet = RelayFrame.Decode(
            RelayFrame.EncodePacket(RelayFrameType.RecvPacket, endpointId, "payload"u8));
        Assert.Equal(RelayFrameType.RecvPacket, packet.Type);
        Assert.Equal(endpointId, packet.EndpointId);
        Assert.Equal("payload", Encoding.UTF8.GetString(packet.Payload.Span));

        var gone = RelayFrame.Decode(RelayFrame.EncodeEndpointGone(endpointId));
        Assert.Equal(endpointId, gone.EndpointId);

        var status = RelayFrame.Decode(RelayFrame.EncodeStatus(RelayStatusCode.RateLimited, "slow down"));
        Assert.Equal(RelayStatusCode.RateLimited, status.StatusCode);
        Assert.Equal("slow down", status.Message);
    }

    [Fact]
    public void UnknownStatusCodesDecodeInsteadOfFailing()
    {
        // The Status frame has to stay extensible: an older client must be able to receive a
        // status variant it has never heard of without dropping the connection.
        var raw = RelayFrame.EncodeStatus((RelayStatusCode)9999, "from the future");
        var frame = RelayFrame.Decode(raw);

        Assert.Equal(RelayFrameType.Status, frame.Type);
        Assert.Equal("from the future", frame.Message);
    }

    [Fact]
    public void MalformedFramesAreRejected()
    {
        Assert.Throws<IrohProtocolException>(() => RelayFrame.Decode([250]));
        Assert.Throws<IrohProtocolException>(() => RelayFrame.Decode([]));
        Assert.Throws<IrohProtocolException>(() => RelayFrame.Decode([(byte)RelayFrameType.EndpointGone, 1, 2]));
    }

    [Fact]
    public void WebSocketUriUsesTheTlsHost()
    {
        // The url keeps its trailing dot so that it encodes the way iroh encodes it; the name
        // handed to TLS does not, because Windows rejects the mismatch.
        var url = new RelayUrl("https://relay.example.com./");
        var uri = RelayProtocol.ToWebSocketUri(url);

        Assert.Equal("wss", uri.Scheme);
        Assert.Equal("relay.example.com", uri.Host);
        Assert.Equal(RelayProtocol.RelayPath, uri.AbsolutePath);
    }
}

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

        Assert.True(aliceClient.Send(bob.PublicKey, "hello bob"u8));

        var packet = await bobClient.Packets.ReadAsync(Ct);

        Assert.Equal(alice.PublicKey, packet.Source);
        Assert.Equal("hello bob", Encoding.UTF8.GetString(packet.Payload.Span));
        Assert.Equal(2, relay.Server.Metrics.ClientsAccepted);
        Assert.Equal(1, relay.Server.Metrics.PacketsForwarded);
    }

    [Fact]
    public async Task TheRelayReportsTheAddressItSeesUsAt()
    {
        // This is the STUN equivalent that hole-punching needs.
        await using var relay = await TestRelay.StartAsync();
        await using var client = RelayClient.Start(relay.Url, SecretKey.Generate());

        await client.WaitUntilConnectedAsync(Ct);

        Assert.NotNull(client.ObservedAddress);
        Assert.Equal(IPAddress.Loopback, client.ObservedAddress!.Address);
        Assert.NotEqual(0, client.ObservedAddress.Port);
    }

    [Fact]
    public async Task ABadSignatureIsRejected()
    {
        await using var relay = await TestRelay.StartAsync();

        var impostor = SecretKey.Generate();
        using var socket = new System.Net.WebSockets.ClientWebSocket();
        await socket.ConnectAsync(RelayProtocol.ToWebSocketUri(relay.Url), Ct);

        var buffer = new byte[1024];
        await socket.ReceiveAsync(buffer, Ct);

        // A signature over the wrong message: valid Ed25519, wrong content.
        var forged = impostor.Sign("not the challenge"u8);
        await socket.SendAsync(
            RelayFrame.EncodeClientInfo(impostor.PublicKey, forged),
            System.Net.WebSockets.WebSocketMessageType.Binary,
            endOfMessage: true,
            Ct);

        var result = await socket.ReceiveAsync(buffer, Ct);

        Assert.Equal(System.Net.WebSockets.WebSocketMessageType.Close, result.MessageType);
        Assert.Equal(1, relay.Server.Metrics.ClientsRejected);
        Assert.False(relay.Server.IsConnected(impostor.PublicKey));
    }

    [Fact]
    public async Task PacketsForAnAbsentEndpointReportItGone()
    {
        await using var relay = await TestRelay.StartAsync();
        await using var client = RelayClient.Start(relay.Url, SecretKey.Generate());
        await client.WaitUntilConnectedAsync(Ct);

        client.Send(SecretKey.Generate().PublicKey, "nobody home"u8);

        // The packet is counted as undeliverable rather than silently swallowed.
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (relay.Server.Metrics.PacketsUndeliverable == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(25, Ct);
        }

        Assert.Equal(1, relay.Server.Metrics.PacketsUndeliverable);
        Assert.Equal(0, relay.Server.Metrics.PacketsForwarded);
    }

    [Fact]
    public async Task ARateLimitedClientIsToldSoAndCounted()
    {
        // n0-computer/iroh#4453 and #4454: throttling has to be both measurable and visible to
        // the client, otherwise a slow relay is indistinguishable from a broken network.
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

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (relay.Server.Metrics.ClientsRateLimited == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(relay.Server.Metrics.ClientsRateLimited > 0);
    }
}

public class RelayedConnectionTests
{
    private const string EchoAlpn = "iroh-dotnet-test/echo/0";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task TwoEndpointsConnectThroughTheRelayWithNoDirectPath()
    {
        // The end-to-end claim of this phase: a QUIC connection carried entirely by the relay,
        // with the peers never exchanging a packet directly.
        await using var relay = await TestRelay.StartAsync();

        var serverOptions = new EndpointOptions
        {
            BindAddress = new IPEndPoint(IPAddress.Loopback, 0),
            RelayUrl = relay.Url,
            ConnectTimeout = TimeSpan.FromSeconds(30),
        };
        serverOptions.Alpns.Add(EchoAlpn);

        await using var server = await Endpoint.BindAsync(serverOptions, Ct);

        var clientOptions = new EndpointOptions
        {
            BindAddress = new IPEndPoint(IPAddress.Loopback, 0),
            RelayUrl = relay.Url,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            // No direct addresses are offered below, and this makes sure none are tried.
            ForceRelay = true,
        };

        await using var client = await Endpoint.BindAsync(clientOptions, Ct);

        // Both sides must be on the relay before the peer can be reached through it.
        var ready = DateTime.UtcNow.AddSeconds(15);
        while (!(server.IsOnline && client.IsOnline) && DateTime.UtcNow < ready)
        {
            await Task.Delay(25, Ct);
        }

        Assert.True(server.IsOnline, "the accepting endpoint never came online");
        Assert.True(client.IsOnline, "the dialling endpoint never came online");

        var serving = Task.Run(async () =>
        {
            await using var accepted = await server.AcceptAsync(Ct);
            await using var stream = await accepted.AcceptStreamAsync(Ct);
            await stream.CopyToAsync(stream, Ct);
            stream.CompleteWrites();
            return accepted.RemoteEndpointId;
        });

        // Identity only: no direct addresses at all, so the relay is the only way through.
        await using var connection = await client.ConnectAsync(
            new EndpointAddr(server.EndpointId, relayUrl: relay.Url),
            EchoAlpn,
            Ct);

        await using var stream = await connection.OpenBidirectionalStreamAsync(Ct);
        await stream.WriteAsync("relayed hello"u8.ToArray(), Ct);
        stream.CompleteWrites();

        using var echoed = new MemoryStream();
        await stream.CopyToAsync(echoed, Ct);

        Assert.Equal("relayed hello", Encoding.UTF8.GetString(echoed.ToArray()));
        Assert.Equal(client.EndpointId, await serving);
        Assert.True(relay.Server.Metrics.PacketsForwarded > 0);
    }

    [Fact]
    public async Task ARelayedConnectionUpgradesItselfToADirectPath()
    {
        // The behaviour iroh exists for: start on the relay, then get off it. Both endpoints are
        // on the same host here, so hole-punching should succeed almost immediately.
        await using var relay = await TestRelay.StartAsync();

        var serverOptions = new EndpointOptions
        {
            BindAddress = new IPEndPoint(IPAddress.Loopback, 0),
            RelayUrl = relay.Url,
            ConnectTimeout = TimeSpan.FromSeconds(30),
        };
        serverOptions.Alpns.Add(EchoAlpn);

        await using var server = await Endpoint.BindAsync(serverOptions, Ct);

        await using var client = await Endpoint.BindAsync(
            new EndpointOptions
            {
                BindAddress = new IPEndPoint(IPAddress.Loopback, 0),
                RelayUrl = relay.Url,
                ConnectTimeout = TimeSpan.FromSeconds(30),
                ForceRelay = true,
            },
            Ct);

        await WaitForAsync(() => server.IsOnline && client.IsOnline, TimeSpan.FromSeconds(15));

        Assert.NotEmpty(client.HolePunchingCandidates);

        var serving = Task.Run(
            async () =>
            {
                await using var accepted = await server.AcceptAsync(Ct);
                await using var stream = await accepted.AcceptStreamAsync(Ct);
                await stream.CopyToAsync(stream, Ct);
                stream.CompleteWrites();
            },
            TestContext.Current.CancellationToken);

        await using var connection = await client.ConnectAsync(
            new EndpointAddr(server.EndpointId, relayUrl: relay.Url),
            EchoAlpn,
            Ct);

        var upgraded = await WaitForAsync(
            () => client.GetDirectAddress(server.EndpointId) is not null,
            TimeSpan.FromSeconds(20));

        Assert.True(upgraded, "the connection never left the relay");

        // And the connection keeps working across the switch, which is the whole point of hiding
        // the path change from QUIC.
        await using var stream = await connection.OpenBidirectionalStreamAsync(Ct);
        await stream.WriteAsync("still here"u8.ToArray(), Ct);
        stream.CompleteWrites();

        using var echoed = new MemoryStream();
        await stream.CopyToAsync(echoed, Ct);

        Assert.Equal("still here", Encoding.UTF8.GetString(echoed.ToArray()));
        await serving;
    }

    private static async Task<bool> WaitForAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }

            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        return condition();
    }

    [Fact]
    public async Task AnEndpointWithoutARelayIsNotOnline()
    {
        // n0-computer/iroh#3713 asks what "online" actually means. Here it means exactly one
        // thing: reachable by peers that cannot see us directly.
        await using var endpoint = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        Assert.False(endpoint.IsOnline);
        Assert.Null(endpoint.ObservedAddress);
    }
}
