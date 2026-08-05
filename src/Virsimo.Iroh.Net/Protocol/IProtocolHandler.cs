namespace Virsimo.Iroh.Net.Protocol;

/// <summary>
/// Handles inbound connections for one ALPN protocol.
/// </summary>
/// <remarks>
/// The handler owns the connection it is given and should dispose it when finished. Handlers may
/// be long-running: the <see cref="Router"/> does not hold onto anything for the lifetime of a
/// handler beyond what it needs to shut down, which is the leak upstream reports in
/// n0-computer/iroh#3963.
/// </remarks>
public interface IProtocolHandler
{
    /// <summary>
    /// Serves one accepted connection. Exceptions are logged and close the connection; they never
    /// take down the router.
    /// </summary>
    Task AcceptAsync(Connection connection, CancellationToken cancellationToken);

    /// <summary>Called once when the router shuts down.</summary>
    ValueTask ShutdownAsync() => ValueTask.CompletedTask;
}

/// <summary>
/// Adapts a delegate to <see cref="IProtocolHandler"/>, for protocols small enough that a class
/// would be ceremony.
/// </summary>
public sealed class DelegateProtocolHandler : IProtocolHandler
{
    private readonly Func<Connection, CancellationToken, Task> _handler;

    /// <summary>Creates a handler from a delegate.</summary>
    public DelegateProtocolHandler(Func<Connection, CancellationToken, Task> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _handler = handler;
    }

    /// <inheritdoc/>
    public Task AcceptAsync(Connection connection, CancellationToken cancellationToken) =>
        _handler(connection, cancellationToken);
}
