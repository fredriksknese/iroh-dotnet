using Iroh.Net;
using Iroh.Net.Protocol;

// The counterpart to upstream iroh's echo example: accept connections on one ALPN and echo back
// whatever arrives. Run this, copy the ticket it prints, and pass it to the EchoClient example.
const string Alpn = "iroh-dotnet/echo/0";

var options = new EndpointOptions();
options.Alpns.Add(Alpn);

await using var endpoint = await Endpoint.BindAsync(options);

await using var router = Router.Create(endpoint)
    .Accept(Alpn, async (connection, cancellationToken) =>
    {
        Console.WriteLine($"  <- connection from {connection.RemoteEndpointId.ToShortString()} " +
                          $"at {connection.RemoteAddress}");

        await using var stream = await connection.AcceptStreamAsync(cancellationToken);
        await stream.CopyToAsync(stream, cancellationToken);
        stream.CompleteWrites();
    })
    .Spawn();

Console.WriteLine($"endpoint id : {endpoint.EndpointId}");
Console.WriteLine($"listening on: {string.Join(", ", endpoint.Address.DirectAddresses)}");
Console.WriteLine();
Console.WriteLine("ticket:");
Console.WriteLine(endpoint.Ticket);
Console.WriteLine();
Console.WriteLine("Waiting for connections. Press Ctrl+C to stop.");

using var stopping = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stopping.Cancel();
};

try
{
    await Task.Delay(Timeout.InfiniteTimeSpan, stopping.Token);
}
catch (OperationCanceledException)
{
    Console.WriteLine("Shutting down.");
}
