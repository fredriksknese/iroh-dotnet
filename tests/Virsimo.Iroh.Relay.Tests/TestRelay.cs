using System.Buffers;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Virsimo.Iroh.Base;
using Xunit;

namespace Virsimo.Iroh.Relay.Tests;

/// <summary>
/// A relay server on a real Kestrel socket on an ephemeral port, so tests exercise the actual
/// websocket path rather than an in-memory stand-in.
/// </summary>
internal sealed class TestRelay : IAsyncDisposable
{
    private readonly WebApplication _app;

    private TestRelay(WebApplication app, RelayServer server, RelayUrl url)
    {
        _app = app;
        Server = server;
        Url = url;
    }

    public RelayServer Server { get; }

    public RelayUrl Url { get; }

    public static async Task<TestRelay> StartAsync(RelayServerOptions? options = null)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");

        var server = new RelayServer(options, builder.Services.BuildServiceProvider()
            .GetService<ILoggerFactory>());

        var app = builder.Build();
        app.UseWebSockets();
        app.MapRelay(server);

        await app.StartAsync();

        var address = app.Urls.First();
        return new TestRelay(app, server, new RelayUrl(address));
    }

    public async ValueTask DisposeAsync()
    {
        await Server.DisposeAsync();
        await _app.StopAsync();
        await _app.DisposeAsync();
    }
}

/// <summary>
/// A relay connection driven frame by frame.
/// </summary>
/// <remarks>
/// <see cref="RelayClient"/> hides the frames it handles on the caller's behalf, which is right for
/// a client and useless for asserting that the server emitted a particular one. This drives the
/// same wire protocol by hand instead.
/// </remarks>
internal sealed class RawRelayConnection : IAsyncDisposable
{
    private readonly ClientWebSocket _socket;

    private RawRelayConnection(ClientWebSocket socket, RelayProtocolVersion version)
    {
        _socket = socket;
        Version = version;
    }

    public RelayProtocolVersion Version { get; }

    /// <summary>Opens a connection and completes the handshake as <paramref name="secretKey"/>.</summary>
    public static async Task<RawRelayConnection> ConnectAsync(
        RelayUrl url,
        SecretKey secretKey,
        CancellationToken cancellationToken,
        params string[] offeredVersions)
    {
        var connection = await OpenAsync(url, cancellationToken, offeredVersions);

        var challenge = RelayHandshake.Decode(await connection.ReceiveAsync(cancellationToken));
        Assert.Equal(RelayFrameType.ServerChallenge, challenge.Type);

        await connection.SendAsync(
            RelayHandshake.EncodeClientAuth(
                secretKey.PublicKey,
                RelayHandshake.SignChallenge(secretKey, challenge.Payload.Span)),
            cancellationToken);

        var confirmation = RelayHandshake.Decode(await connection.ReceiveAsync(cancellationToken));
        Assert.Equal(RelayFrameType.ServerConfirmsAuth, confirmation.Type);

        return connection;
    }

    /// <summary>Opens a connection and stops before the handshake.</summary>
    public static async Task<RawRelayConnection> OpenAsync(
        RelayUrl url,
        CancellationToken cancellationToken,
        params string[] offeredVersions)
    {
        var socket = new ClientWebSocket();
        foreach (var version in offeredVersions.Length == 0 ? RelayProtocol.SupportedVersions : offeredVersions)
        {
            socket.Options.AddSubProtocol(version);
        }

        await socket.ConnectAsync(RelayProtocol.ToWebSocketUri(url), cancellationToken);

        Assert.True(RelayProtocol.TryParseVersion(socket.SubProtocol, out var negotiated));
        return new RawRelayConnection(socket, negotiated);
    }

    public ValueTask SendAsync(byte[] frame, CancellationToken cancellationToken) =>
        _socket.SendAsync(frame.AsMemory(), WebSocketMessageType.Binary, endOfMessage: true, cancellationToken);

    public async Task<byte[]> ReceiveAsync(CancellationToken cancellationToken)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(RelayProtocol.MaxFrameSize);
        try
        {
            using var message = new MemoryStream();
            while (true)
            {
                var result = await _socket.ReceiveAsync(buffer.AsMemory(), cancellationToken);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    throw new IrohConnectionLostException("The relay closed the connection.");
                }

                message.Write(buffer, 0, result.Count);
                if (result.EndOfMessage)
                {
                    return message.ToArray();
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Reads relay frames until one of <paramref name="type"/> arrives.</summary>
    public async Task<RelayFrame> ReceiveFrameAsync(RelayFrameType type, CancellationToken cancellationToken)
    {
        while (true)
        {
            var frame = RelayFrame.DecodeFromRelay(await ReceiveAsync(cancellationToken), Version);
            if (frame.Type == type)
            {
                return frame;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (_socket.State == WebSocketState.Open)
            {
                await _socket.CloseAsync(WebSocketCloseStatus.NormalClosure, null, CancellationToken.None);
            }
        }
        catch (WebSocketException)
        {
        }

        _socket.Dispose();
    }
}
