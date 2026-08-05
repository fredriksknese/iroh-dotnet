using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net.Native;

namespace Virsimo.Iroh.Net;

/// <summary>
/// A bidirectional QUIC stream.
/// </summary>
/// <remarks>
/// <para>
/// QUIC gives each direction its own half; .NET wants one duplex <see cref="Stream"/>, so both
/// halves live here. <see cref="CompleteWrites"/> is what iroh calls <c>finish</c>: it tells the
/// peer no more data is coming without tearing down the receive half, which is how a request
/// followed by a response on one stream works.
/// </para>
/// <para>
/// Reading and writing at the same time is supported and is the normal case for a stream being
/// copied in both directions. Two concurrent reads are not: they are serialized, which turns a
/// programming error into slow rather than into interleaved nonsense.
/// </para>
/// </remarks>
public sealed class IrohStream : Stream
{
    /// <summary>The code used when a stream is torn down because an operation was cancelled.</summary>
    private const uint CancelledErrorCode = 0;

    private readonly NativeStreamHandle _handle;
    private Task? _finishing;
    private bool _writesCompleted;

    internal IrohStream(NativeStreamHandle handle) => _handle = handle;

    /// <inheritdoc/>
    public override bool CanRead => !_handle.IsClosed;

    /// <inheritdoc/>
    public override bool CanWrite => !_handle.IsClosed && !_writesCompleted;

    /// <summary>Always false: a QUIC stream has no length and no position to seek to.</summary>
    public override bool CanSeek => false;

    /// <inheritdoc/>
    public override long Length => throw new NotSupportedException("A QUIC stream has no length.");

    /// <inheritdoc/>
    public override long Position
    {
        get => throw new NotSupportedException("A QUIC stream has no position.");
        set => throw new NotSupportedException("A QUIC stream has no position.");
    }

    /// <inheritdoc/>
    public override async ValueTask<int> ReadAsync(
        Memory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        var read = await NativeOperation.RunWithBufferAsync(
            buffer,
            copyBack: true,
            (pointer, length, callback, userData) =>
                _handle.Use(stream => NativeMethods.iroh_stream_read(stream, pointer, length, callback, userData)),
            "Reading from the stream",
            Abort,
            cancellationToken).ConfigureAwait(false);

        return (int)read;
    }

    /// <inheritdoc/>
    public override async ValueTask WriteAsync(
        ReadOnlyMemory<byte> buffer,
        CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return;
        }

        ObjectDisposedException.ThrowIf(_writesCompleted, this);

        await NativeOperation.RunWithBufferAsync(
            System.Runtime.InteropServices.MemoryMarshal.AsMemory(buffer),
            copyBack: false,
            (pointer, length, callback, userData) =>
                _handle.Use(stream => NativeMethods.iroh_stream_write(stream, pointer, length, callback, userData)),
            "Writing to the stream",
            Abort,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Tells the peer that nothing more will be written, leaving the receive half open.
    /// </summary>
    public void CompleteWrites()
    {
        if (_writesCompleted || _handle.IsClosed)
        {
            return;
        }

        _writesCompleted = true;

        // Kept rather than discarded: disposing the stream releases the handle, and doing that
        // before the finish has been handed to QUIC loses the end-of-stream marker the peer is
        // waiting for. DisposeAsync waits for this.
        _finishing = NativeOperation.RunAsync(
            (callback, userData) =>
                _handle.Use(stream => NativeMethods.iroh_stream_finish(stream, callback, userData)),
            "Completing writes");
    }

    /// <inheritdoc/>
    public override int Read(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        return ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    }

    /// <inheritdoc/>
    public override void Write(byte[] buffer, int offset, int count)
    {
        ValidateBufferArguments(buffer, offset, count);
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();
    }

    /// <summary>Does nothing: writes are handed to QUIC as they are made.</summary>
    public override void Flush()
    {
    }

    /// <inheritdoc/>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <inheritdoc/>
    public override long Seek(long offset, SeekOrigin origin) =>
        throw new NotSupportedException("A QUIC stream cannot be sought.");

    /// <inheritdoc/>
    public override void SetLength(long value) =>
        throw new NotSupportedException("A QUIC stream has no length.");

    /// <inheritdoc/>
    public override async ValueTask DisposeAsync()
    {
        CompleteWrites();
        await WaitForFinishAsync().ConfigureAwait(false);
        _handle.Dispose();

        await base.DisposeAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    /// <inheritdoc/>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CompleteWrites();
            WaitForFinishAsync().AsTask().GetAwaiter().GetResult();
            _handle.Dispose();
        }

        base.Dispose(disposing);
    }

    private async ValueTask WaitForFinishAsync()
    {
        if (_finishing is not { } finishing)
        {
            return;
        }

        try
        {
            await finishing.ConfigureAwait(false);
        }
        catch (IrohException)
        {
            // The peer tearing the stream down first is not a reason to fail a dispose.
        }
    }

    /// <summary>
    /// Tears the stream down, which is the only way to make a read or write in flight give up.
    /// </summary>
    private void Abort()
    {
        if (_handle.IsClosed)
        {
            return;
        }

        _handle.Use(stream => NativeMethods.iroh_stream_abort(stream, CancelledErrorCode));
    }
}
