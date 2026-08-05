using System.Text;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net;

const string Alpn = "iroh-dotnet/echo/0";

if (args.Length == 0)
{
    Console.Error.WriteLine("usage: EchoClient <ticket> [message]");
    Console.Error.WriteLine("       the ticket is printed by the EchoServer example");
    return 1;
}

if (!EndpointTicket.TryParse(args[0], out var ticket))
{
    Console.Error.WriteLine($"'{args[0]}' is not a valid endpoint ticket.");
    return 1;
}

var message = args.Length > 1 ? string.Join(' ', args[1..]) : "Hello, world!";

await using var endpoint = await Endpoint.BindAsync();

Console.WriteLine($"dialling {ticket!.Address.EndpointId.ToShortString()}...");

await using var connection = await endpoint.ConnectAsync(ticket.Address, Alpn);

Console.WriteLine($"connected to {connection.RemoteEndpointId.ToShortString()} over {connection.Alpn}");

await using var stream = await connection.OpenBidirectionalStreamAsync();
await stream.WriteAsync(Encoding.UTF8.GetBytes(message));
stream.CompleteWrites();

using var response = new MemoryStream();
await stream.CopyToAsync(response);

Console.WriteLine($"sent    : {message}");
Console.WriteLine($"received: {Encoding.UTF8.GetString(response.ToArray())}");

await connection.CloseAsync();
return 0;
