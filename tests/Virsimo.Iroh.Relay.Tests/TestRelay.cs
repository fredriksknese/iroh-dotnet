using Virsimo.Iroh.Base;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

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
