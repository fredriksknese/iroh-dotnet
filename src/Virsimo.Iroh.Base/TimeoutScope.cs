namespace Virsimo.Iroh.Base;

/// <summary>
/// A cancellation token that trips when the caller cancels, when the owner shuts down, or when a
/// deadline passes — whichever happens first.
/// </summary>
/// <remarks>
/// Every network operation in iroh-dotnet runs inside one of these, which is how the "no call can
/// hang forever" rule is actually enforced. The deadline comes from a <see cref="TimeProvider"/>
/// so tests can control time instead of sleeping — <c>CancellationTokenSource.CancelAfter</c> has
/// no <see cref="TimeProvider"/> overload, which is why this wrapper exists at all.
/// </remarks>
public sealed class TimeoutScope : IDisposable
{
    private readonly CancellationTokenSource _timeout;
    private readonly CancellationTokenSource _linked;

    /// <summary>Creates a scope combining a deadline with up to two existing tokens.</summary>
    public TimeoutScope(
        TimeSpan timeout,
        TimeProvider timeProvider,
        CancellationToken first = default,
        CancellationToken second = default)
    {
        ArgumentNullException.ThrowIfNull(timeProvider);

        _timeout = new CancellationTokenSource(timeout, timeProvider);
        _linked = CancellationTokenSource.CreateLinkedTokenSource(first, second, _timeout.Token);
    }

    /// <summary>The combined token.</summary>
    public CancellationToken Token => _linked.Token;

    /// <summary>Whether the deadline is what tripped, as opposed to a caller cancelling.</summary>
    public bool TimedOut => _timeout.IsCancellationRequested;

    /// <inheritdoc/>
    public void Dispose()
    {
        _linked.Dispose();
        _timeout.Dispose();
    }
}
