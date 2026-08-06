using Virsimo.Iroh.Relay;

// A runnable relay speaking iroh's relay protocol, so a Rust iroh endpoint can use it. Endpoints
// that cannot reach each other directly connect here instead, and the relay forwards their
// (end-to-end encrypted) packets until hole-punching succeeds.
//
//   dotnet run --project tools/Virsimo.Iroh.RelayServer -- --urls http://0.0.0.0:8080
//
// Configuration, via appsettings or environment variables under the Relay section:
//   Relay:ClientReceiveBytesPerSecond   sustained per-client rate limit, 0 = unlimited
//   Relay:ClientSendQueueDepth          packets queued per client before dropping

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSingleton(serviceProvider =>
{
    var configuration = serviceProvider.GetRequiredService<IConfiguration>().GetSection("Relay");
    var options = new RelayServerOptions();
    configuration.Bind(options);

    return new RelayServer(options, serviceProvider.GetRequiredService<ILoggerFactory>());
});

var app = builder.Build();
var relay = app.Services.GetRequiredService<RelayServer>();

app.UseWebSockets();
app.MapRelay(relay);

app.MapGet("/", () => Results.Text(
    $"Virsimo.Iroh relay, speaking {RelayProtocol.SupportedVersionsHeader}.\n" +
    $"clients connected: {relay.ConnectedClients}\n"));

app.MapGet("/metrics", () => Results.Json(new
{
    clients_connected = relay.ConnectedClients,
    clients_accepted = relay.Metrics.ClientsAccepted,
    clients_rejected = relay.Metrics.ClientsRejected,
    clients_rate_limited = relay.Metrics.ClientsRateLimited,
    packets_forwarded = relay.Metrics.PacketsForwarded,
    packets_dropped = relay.Metrics.PacketsDropped,
    packets_undeliverable = relay.Metrics.PacketsUndeliverable,
    bytes_forwarded = relay.Metrics.BytesForwarded,
}));

await app.RunAsync();
