using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;

namespace Virsimo.Iroh.Relay;

/// <summary>Hosts a <see cref="RelayServer"/> in an ASP.NET Core application.</summary>
public static class RelayEndpointRouteBuilderExtensions
{
    /// <summary>
    /// Maps the relay's websocket endpoint and its address-probe endpoint.
    /// </summary>
    /// <remarks>
    /// Call <see cref="WebSocketMiddlewareExtensions.UseWebSockets(IApplicationBuilder)"/> first.
    /// </remarks>
    public static IEndpointRouteBuilder MapRelay(this IEndpointRouteBuilder endpoints, RelayServer server)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(server);

        endpoints.Map(RelayProtocol.RelayPath, server.HandleAsync);
        endpoints.MapGet(RelayProtocol.ProbePath, RelayServer.HandleProbeAsync);

        return endpoints;
    }
}
