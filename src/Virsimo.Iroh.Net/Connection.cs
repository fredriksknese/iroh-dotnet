using System.Runtime.InteropServices;
using System.Text;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net.Native;

namespace Virsimo.Iroh.Net;

/// <summary>
/// An authenticated QUIC connection to a peer identified by its <see cref="EndpointId"/>.
/// </summary>
/// <remarks>
/// A connection only exists once the peer has proved possession of its identity, so
/// <see cref="RemoteEndpointId"/> is always trustworthy.
/// </remarks>
public sealed class Connection : IAsyncDisposable
{
    /// <summary>The code sent when a connection is closed without one being given.</summary>
    private const uint DefaultCloseCode = 0;

    private readonly NativeConnectionHandle _handle;
    private readonly Lazy<string> _alpn;

    internal Connection(NativeConnectionHandle handle, ConnectionDirection direction)
    {
        _handle = handle;
        Direction = direction;
        RemoteEndpointId = ReadRemoteEndpointId(handle);
        _alpn = new Lazy<string>(() => ReadAlpn(handle));
    }

    /// <summary>The authenticated identity of the peer.</summary>
    public EndpointId RemoteEndpointId { get; }

    /// <summary>Whether we dialled the peer or the peer dialled us.</summary>
    public ConnectionDirection Direction { get; }

    /// <summary>The negotiated ALPN protocol.</summary>
    public string Alpn => _alpn.Value;

    /// <summary>Opens a bidirectional stream.</summary>
    /// <remarks>
    /// The peer does not see the stream until something is written to it, which is why a protocol
    /// that opens a stream and then waits to be spoken to first will wait forever.
    /// </remarks>
    public async ValueTask<IrohStream> OpenBidirectionalStreamAsync(
        CancellationToken cancellationToken = default)
    {
        var stream = await NativeOperation.RunAsync(
            (callback, userData) =>
                _handle.Use(connection => NativeMethods.iroh_connection_open_bi(connection, callback, userData)),
            "Opening a stream",
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return new IrohStream(new NativeStreamHandle((nint)stream));
    }

    /// <summary>Accepts the next stream opened by the peer.</summary>
    public async ValueTask<IrohStream> AcceptStreamAsync(CancellationToken cancellationToken = default)
    {
        var stream = await NativeOperation.RunAsync(
            (callback, userData) =>
                _handle.Use(connection => NativeMethods.iroh_connection_accept_bi(connection, callback, userData)),
            "Accepting a stream",
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return new IrohStream(new NativeStreamHandle((nint)stream));
    }

    /// <summary>Closes the connection with an application-defined code.</summary>
    public ValueTask CloseAsync(uint errorCode = DefaultCloseCode, ReadOnlyMemory<byte> reason = default)
    {
        if (_handle.IsClosed)
        {
            return ValueTask.CompletedTask;
        }

        var bytes = reason.ToArray();
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);

        try
        {
            _handle.Use(connection => NativeMethods.iroh_connection_close(
                connection,
                errorCode,
                bytes.Length == 0 ? 0 : pin.AddrOfPinnedObject(),
                (nuint)bytes.Length));
        }
        finally
        {
            pin.Free();
        }

        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Waits for the connection to end, giving up after <paramref name="timeout"/>.
    /// </summary>
    /// <remarks>
    /// Returns whether the connection actually ended. This is how a side that has finished writing
    /// lets the peer read what is still in flight before the connection goes away.
    /// </remarks>
    public async Task<bool> WaitClosedAsync(TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        if (_handle.IsClosed)
        {
            return true;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(timeout);

        try
        {
            // Every way a connection ends arrives here as a failure, including the ordinary one, so
            // reaching this point at all means it is over.
            await NativeOperation.RunAsync(
                (callback, userData) =>
                    _handle.Use(connection => NativeMethods.iroh_connection_closed(connection, callback, userData)),
                "Waiting for the connection to close",
                cancellationToken: deadline.Token).ConfigureAwait(false);

            return true;
        }
        catch (IrohException)
        {
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        _handle.Dispose();
    }

    /// <inheritdoc/>
    public override string ToString() => $"Connection({RemoteEndpointId.ToShortString()}, {Alpn}, {Direction})";

    private static EndpointId ReadRemoteEndpointId(NativeConnectionHandle handle)
    {
        var bytes = new byte[EndpointId.Size];
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);

        int status;
        try
        {
            status = handle.Use(connection =>
                NativeMethods.iroh_connection_remote_id(connection, pin.AddrOfPinnedObject()));
        }
        finally
        {
            pin.Free();
        }

        if ((NativeStatus)status != NativeStatus.Ok)
        {
            throw new IrohException($"The native transport could not report the peer's identity ({(NativeStatus)status}).");
        }

        return new EndpointId(bytes);
    }

    private static string ReadAlpn(NativeConnectionHandle handle) =>
        Encoding.UTF8.GetString(NativeBuffer.Read(
            (pointer, capacity, needed) =>
                handle.Use(connection => NativeMethods.iroh_connection_alpn(connection, pointer, capacity, needed)),
            "the connection's alpn"));
}
