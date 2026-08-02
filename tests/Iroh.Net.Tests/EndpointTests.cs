using System.Net;
using System.Text;
using Iroh.Base;
using Iroh.Net.Discovery;
using Iroh.Net.Protocol;
using Xunit;

namespace Iroh.Net.Tests;

public class EndpointTests
{
    private const string EchoAlpn = "iroh-dotnet-test/echo/0";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static EndpointOptions Dialing() => new()
    {
        BindAddress = new IPEndPoint(IPAddress.Loopback, 0),
        ConnectTimeout = TimeSpan.FromSeconds(20),
    };

    private static EndpointOptions Listening(params string[] alpns)
    {
        var options = Dialing();
        foreach (var alpn in alpns)
        {
            options.Alpns.Add(alpn);
        }

        return options;
    }

    private static EndpointAddr LoopbackAddress(Endpoint endpoint) =>
        new(endpoint.EndpointId, [new IPEndPoint(IPAddress.Loopback, endpoint.BoundAddress!.Port)]);

    [Fact]
    public async Task TwoEndpointsExchangeDataAndAuthenticateEachOther()
    {
        await using var server = await Endpoint.BindAsync(Listening(EchoAlpn), Ct);
        await using var client = await Endpoint.BindAsync(Dialing(), Ct);

        var serving = Task.Run(async () =>
        {
            await using var accepted = await server.AcceptAsync(Ct);
            await using var stream = await accepted.AcceptStreamAsync(Ct);
            await stream.CopyToAsync(stream, Ct);
            stream.CompleteWrites();
            return accepted.RemoteEndpointId;
        });

        await using var connection = await client.ConnectAsync(LoopbackAddress(server), EchoAlpn, Ct);

        Assert.Equal(server.EndpointId, connection.RemoteEndpointId);
        Assert.Equal(EchoAlpn, connection.Alpn);

        await using var clientStream = await connection.OpenBidirectionalStreamAsync(Ct);
        var payload = "hello, world!"u8.ToArray();
        await clientStream.WriteAsync(payload, Ct);
        clientStream.CompleteWrites();

        using var echoed = new MemoryStream();
        await clientStream.CopyToAsync(echoed, Ct);

        Assert.Equal(payload, echoed.ToArray());

        // The server sees the client's identity too, which only works if the client's own
        // certificate was accepted — the mutual-TLS half of the handshake.
        Assert.Equal(client.EndpointId, await serving);
    }

    [Fact]
    public async Task ConnectingToAnUnknownIdentityFailsFastInsteadOfHanging()
    {
        // n0-computer/iroh#3492: upstream this hangs forever.
        await using var client = await Endpoint.BindAsync(Dialing(), Ct);

        var unknown = SecretKey.Generate().PublicKey;

        var failure = await Assert.ThrowsAsync<NoAddressesException>(
            () => client.ConnectAsync(unknown, EchoAlpn, Ct));

        Assert.Equal(unknown, failure.EndpointId);
    }

    [Fact]
    public async Task DiallingTheWrongIdentityAtAnAddressIsRejected()
    {
        await using var server = await Endpoint.BindAsync(Listening(EchoAlpn), Ct);

        var options = Dialing();
        options.ConnectTimeout = TimeSpan.FromSeconds(5);
        await using var client = await Endpoint.BindAsync(options, Ct);

        var impostor = new EndpointAddr(
            SecretKey.Generate().PublicKey,
            [new IPEndPoint(IPAddress.Loopback, server.BoundAddress!.Port)]);

        await Assert.ThrowsAsync<IrohConnectException>(
            () => client.ConnectAsync(impostor, EchoAlpn, Ct));
    }

    [Fact]
    public async Task DiscoveryProvidesAddressesWhenTheCallerHasNone()
    {
        await using var server = await Endpoint.BindAsync(Listening(EchoAlpn), Ct);

        var options = Dialing();
        options.Discovery.Add(new StaticDiscovery().Add(LoopbackAddress(server)));
        await using var client = await Endpoint.BindAsync(options, Ct);

        var serving = Task.Run(async () =>
        {
            await using var accepted = await server.AcceptAsync(Ct);
            return accepted.RemoteEndpointId;
        });

        await using var connection = await client.ConnectAsync(server.EndpointId, EchoAlpn, Ct);

        Assert.Equal(server.EndpointId, connection.RemoteEndpointId);
        Assert.Equal(client.EndpointId, await serving);
    }

    [Fact]
    public async Task ValidatorCanRefuseAPeer()
    {
        var options = Listening(EchoAlpn);
        options.EndpointIdValidator = new AllowListValidator([]);
        await using var server = await Endpoint.BindAsync(options, Ct);

        var clientOptions = Dialing();
        clientOptions.ConnectTimeout = TimeSpan.FromSeconds(5);
        await using var client = await Endpoint.BindAsync(clientOptions, Ct);

        await using var connection = await client.ConnectAsync(LoopbackAddress(server), EchoAlpn, Ct);

        // The server drops the connection instead of handing it to a protocol handler; the client
        // notices as soon as it tries to use it.
        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var stream = await connection.OpenBidirectionalStreamAsync(Ct);
            await stream.WriteAsync("ping"u8.ToArray(), Ct);
            stream.CompleteWrites();
            using var response = new MemoryStream();
            await stream.CopyToAsync(response, Ct);
        });
    }

    [Fact]
    public async Task AFailedHandshakeDoesNotKillTheListener()
    {
        // Found while building this: one peer aborting its handshake threw out of the accept loop
        // and left the endpoint silently unreachable for everyone else.
        await using var server = await Endpoint.BindAsync(Listening(EchoAlpn), Ct);

        var options = Dialing();
        options.ConnectTimeout = TimeSpan.FromSeconds(5);
        await using var client = await Endpoint.BindAsync(options, Ct);

        var impostor = new EndpointAddr(
            SecretKey.Generate().PublicKey,
            [new IPEndPoint(IPAddress.Loopback, server.BoundAddress!.Port)]);

        await Assert.ThrowsAsync<IrohConnectException>(() => client.ConnectAsync(impostor, EchoAlpn, Ct));

        var serving = Task.Run(async () =>
        {
            await using var accepted = await server.AcceptAsync(Ct);
            return accepted.RemoteEndpointId;
        });

        await using var connection = await client.ConnectAsync(LoopbackAddress(server), EchoAlpn, Ct);

        Assert.Equal(server.EndpointId, connection.RemoteEndpointId);
        Assert.Equal(client.EndpointId, await serving);
    }

    [Fact]
    public async Task AddressIncludesLoopbackSoSameHostPeersCanConnect()
    {
        // Discarding local addresses is n0-computer/iroh#3457 and #3541.
        var options = Listening(EchoAlpn);
        options.BindAddress = null;
        await using var server = await Endpoint.BindAsync(options, Ct);

        var address = server.Address;

        Assert.Equal(server.EndpointId, address.EndpointId);
        Assert.NotEmpty(address.DirectAddresses);
        Assert.All(address.DirectAddresses, a => Assert.Equal(server.BoundAddress!.Port, a.Port));
    }
}

public class RouterTests
{
    private const string EchoAlpn = "iroh-dotnet-test/echo/0";
    private const string ReverseAlpn = "iroh-dotnet-test/reverse/0";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RoutesByAlpn()
    {
        var options = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        options.Alpns.Add(EchoAlpn);
        options.Alpns.Add(ReverseAlpn);

        await using var server = await Endpoint.BindAsync(options, Ct);
        await using var router = Router.Create(server)
            .Accept(EchoAlpn, async (connection, ct) =>
            {
                await using var stream = await connection.AcceptStreamAsync(ct);
                await stream.CopyToAsync(stream, ct);
                stream.CompleteWrites();
            })
            .Accept(ReverseAlpn, async (connection, ct) =>
            {
                await using var stream = await connection.AcceptStreamAsync(ct);
                using var buffer = new MemoryStream();
                await stream.CopyToAsync(buffer, ct);
                var reversed = buffer.ToArray().Reverse().ToArray();
                await stream.WriteAsync(reversed, ct);
                stream.CompleteWrites();
            })
            .Spawn();

        await using var client = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        var address = new EndpointAddr(
            server.EndpointId,
            [new IPEndPoint(IPAddress.Loopback, server.BoundAddress!.Port)]);

        Assert.Equal("abc", await RoundTripAsync(client, address, EchoAlpn, "abc"));
        Assert.Equal("cba", await RoundTripAsync(client, address, ReverseAlpn, "abc"));
    }

    [Fact]
    public async Task RefusesHandlersTheEndpointDoesNotListenFor()
    {
        var options = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        options.Alpns.Add(EchoAlpn);
        await using var server = await Endpoint.BindAsync(options, Ct);

        var failure = Assert.Throws<IrohException>(() =>
            Router.Create(server)
                .Accept(ReverseAlpn, (_, _) => Task.CompletedTask)
                .Spawn());

        Assert.Contains(ReverseAlpn, failure.Message, StringComparison.Ordinal);
        Assert.Contains("EndpointOptions.Alpns", failure.Message, StringComparison.Ordinal);
    }

    private static async Task<string> RoundTripAsync(
        Endpoint client,
        EndpointAddr address,
        string alpn,
        string message)
    {
        await using var connection = await client.ConnectAsync(address, alpn, Ct);
        await using var stream = await connection.OpenBidirectionalStreamAsync(Ct);

        await stream.WriteAsync(Encoding.UTF8.GetBytes(message), Ct);
        stream.CompleteWrites();

        using var response = new MemoryStream();
        await stream.CopyToAsync(response, Ct);
        return Encoding.UTF8.GetString(response.ToArray());
    }
}
