using System.Collections.Concurrent;
using Virsimo.Iroh.Base;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Virsimo.Iroh.Net.Protocol;

/// <summary>
/// Accepts connections on an <see cref="Endpoint"/> and routes each one to the handler registered
/// for its ALPN.
/// </summary>
public sealed class Router : IAsyncDisposable
{
    private readonly Endpoint _endpoint;
    private readonly IReadOnlyDictionary<string, IProtocolHandler> _handlers;
    private readonly ConcurrentDictionary<Task, byte> _running = new();
    private readonly CancellationTokenSource _shutdown = new();
    private readonly ILogger _logger;
    private readonly Task _loop;
    private int _disposed;

    private Router(Endpoint endpoint, IReadOnlyDictionary<string, IProtocolHandler> handlers, ILogger logger)
    {
        _endpoint = endpoint;
        _handlers = handlers;
        _logger = logger;
        _loop = Task.Run(() => AcceptLoopAsync(_shutdown.Token));
    }

    /// <summary>The endpoint this router serves.</summary>
    public Endpoint Endpoint => _endpoint;

    /// <summary>Starts building a router for <paramref name="endpoint"/>.</summary>
    public static RouterBuilder Create(Endpoint endpoint) => new(endpoint);

    /// <summary>Stops accepting and waits for in-flight handlers to finish.</summary>
    public async ValueTask ShutdownAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _shutdown.CancelAsync().ConfigureAwait(false);

        try
        {
            await _loop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        var running = _running.Keys.ToArray();
        if (running.Length > 0)
        {
            try
            {
                await Task.WhenAll(running).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "A protocol handler faulted during shutdown.");
            }
        }

        foreach (var handler in _handlers.Values.Distinct())
        {
            try
            {
                await handler.ShutdownAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "A protocol handler faulted while shutting down.");
            }
        }

        _shutdown.Dispose();
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync() => ShutdownAsync();

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                var connection = await _endpoint.AcceptAsync(cancellationToken).ConfigureAwait(false);

                if (!_handlers.TryGetValue(connection.Alpn, out var handler))
                {
                    // Cannot normally happen: the endpoint only negotiates ALPNs it was bound
                    // with. Close cleanly rather than leaving the peer waiting.
                    _logger.LogWarning("No handler registered for ALPN '{Alpn}'.", connection.Alpn);
                    await connection.CloseAsync().ConfigureAwait(false);
                    await connection.DisposeAsync().ConfigureAwait(false);
                    continue;
                }

                Serve(handler, connection, cancellationToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (EndpointClosedException)
        {
        }
    }

    /// <summary>
    /// How long a finished handler waits for the peer to close before closing on it.
    /// </summary>
    private static readonly TimeSpan GracePeriod = TimeSpan.FromSeconds(5);

    private void Serve(IProtocolHandler handler, Connection connection, CancellationToken cancellationToken)
    {
        // The task registers itself and removes itself when it finishes, so a handler that runs
        // for the lifetime of the process costs one dictionary entry and no more.
        Task? task = null;
        task = Task.Run(
            async () =>
            {
                try
                {
                    await handler.AcceptAsync(connection, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (Exception ex)
                {
                    _logger.LogDebug(
                        ex,
                        "Handler for {Alpn} from {Endpoint} faulted.",
                        connection.Alpn,
                        connection.RemoteEndpointId);
                }
                finally
                {
                    // Closing the moment the handler returns cuts off data QUIC has accepted but
                    // not yet delivered, which the peer sees as a lost connection rather than a
                    // finished exchange. Giving the peer a chance to close first is what makes a
                    // request/response handler work without every one of them having to know this.
                    await connection.WaitClosedAsync(GracePeriod, CancellationToken.None)
                        .ConfigureAwait(false);
                    await connection.DisposeAsync().ConfigureAwait(false);

                    if (task is not null)
                    {
                        _running.TryRemove(task, out _);
                    }
                }
            },
            CancellationToken.None);

        _running[task] = 0;

        // If the handler already finished, the removal above may have run before the entry
        // existed; clean up here so nothing is stranded.
        if (task.IsCompleted)
        {
            _running.TryRemove(task, out _);
        }
    }

    /// <summary>Collects protocol handlers and spawns a <see cref="Router"/>.</summary>
    public sealed class RouterBuilder
    {
        private readonly Endpoint _endpoint;
        private readonly Dictionary<string, IProtocolHandler> _handlers = [];
        private ILoggerFactory _loggerFactory = NullLoggerFactory.Instance;

        internal RouterBuilder(Endpoint endpoint)
        {
            ArgumentNullException.ThrowIfNull(endpoint);
            _endpoint = endpoint;
        }

        /// <summary>Registers a handler for an ALPN.</summary>
        public RouterBuilder Accept(string alpn, IProtocolHandler handler)
        {
            ArgumentException.ThrowIfNullOrEmpty(alpn);
            ArgumentNullException.ThrowIfNull(handler);
            _handlers[alpn] = handler;
            return this;
        }

        /// <summary>Registers a delegate handler for an ALPN.</summary>
        public RouterBuilder Accept(string alpn, Func<Connection, CancellationToken, Task> handler) =>
            Accept(alpn, new DelegateProtocolHandler(handler));

        /// <summary>Sets where the router logs.</summary>
        public RouterBuilder WithLogging(ILoggerFactory loggerFactory)
        {
            ArgumentNullException.ThrowIfNull(loggerFactory);
            _loggerFactory = loggerFactory;
            return this;
        }

        /// <summary>Starts the router.</summary>
        /// <exception cref="IrohException">
        /// A handler was registered for an ALPN the endpoint does not listen for. MsQuic fixes the
        /// protocol list when the listener starts, so this cannot be repaired at runtime.
        /// </exception>
        public Router Spawn()
        {
            if (!_endpoint.IsListening)
            {
                throw new IrohException(
                    "The endpoint is not listening, so a router would never accept anything. " +
                    "Add the protocols to EndpointOptions.Alpns before binding.");
            }

            var unlistened = _handlers.Keys.Except(_endpoint.Alpns, StringComparer.Ordinal).ToArray();
            if (unlistened.Length > 0)
            {
                throw new IrohException(
                    $"The endpoint does not listen for {string.Join(", ", unlistened.Select(a => $"'{a}'"))}. " +
                    "MsQuic fixes the ALPN list when the listener starts, so add these to " +
                    "EndpointOptions.Alpns before calling Endpoint.BindAsync.");
            }

            return new Router(_endpoint, _handlers, _loggerFactory.CreateLogger<Router>());
        }
    }
}
