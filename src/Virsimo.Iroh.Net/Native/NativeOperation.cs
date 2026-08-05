using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Net.Native;

/// <summary>
/// One asynchronous native call, presented to the rest of the code as a <see cref="Task"/>.
/// </summary>
/// <remarks>
/// <para>
/// The native side takes a function pointer and an opaque pointer and calls back exactly once. That
/// pointer is a <see cref="GCHandle"/> to an instance of this class, so the completion arrives with
/// everything it needs: the task to resolve, and any buffer that had to stay pinned for the
/// duration.
/// </para>
/// <para>
/// The handle is freed in the callback, which is the only place that can know the native side is
/// finished with it. That is also why a completion must fire even for failures the native code
/// detects immediately — a lost callback would leak the handle and hang the task.
/// </para>
/// </remarks>
internal sealed class NativeOperation
{
    private readonly TaskCompletionSource<ulong> _completion =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private GCHandle _self;
    private GCHandle _buffer;

    private NativeOperation()
    {
    }

    /// <summary>The pointer the native side calls when an operation finishes.</summary>
    internal static nint CallbackPointer { get; } = GetCallbackPointer();

    private static unsafe nint GetCallbackPointer() =>
        (nint)(delegate* unmanaged[Cdecl]<nint, int, ulong, nint, void>)&OnComplete;

    /// <summary>
    /// Runs a native call that reports through a callback, and awaits its completion.
    /// </summary>
    /// <param name="start">Starts the call, given the callback and the operation's identifier.</param>
    /// <param name="what">What the operation was, for the message if it fails.</param>
    /// <param name="onCancel">
    /// Cancels the underlying work. Native operations cannot be cancelled one at a time — the
    /// handle they belong to has to be torn down — so this is what makes a token do anything.
    /// </param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    internal static async Task<ulong> RunAsync(
        Action<nint, nint> start,
        string what,
        Action? onCancel = null,
        CancellationToken cancellationToken = default)
    {
        var operation = new NativeOperation();
        operation._self = GCHandle.Alloc(operation);

        try
        {
            start(CallbackPointer, GCHandle.ToIntPtr(operation._self));
        }
        catch
        {
            operation.Release();
            throw;
        }

        // The native call is already running, so the token cannot stop it being started — only ask
        // for it to be torn down, after which the callback still arrives and the task completes.
        await using var registration = cancellationToken.Register(() => onCancel?.Invoke())
            .ConfigureAwait(false);

        try
        {
            return await operation._completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NativeCallException ex)
        {
            throw ex.Translate(what);
        }
    }

    /// <summary>
    /// Runs a native call that reads into or writes out of <paramref name="buffer"/>, keeping it
    /// pinned until the callback arrives.
    /// </summary>
    /// <remarks>
    /// Cancelling does not un-pin the buffer straight away: the native side may still be writing
    /// into it when the wait gives up, so <paramref name="onCancel"/> has to be what actually stops
    /// it, and the caller must not reuse the buffer before that has taken effect.
    /// </remarks>
    internal static async Task<ulong> RunWithBufferAsync(
        Memory<byte> buffer,
        bool copyBack,
        BufferedCall start,
        string what,
        Action? onCancel = null,
        CancellationToken cancellationToken = default)
    {
        var operation = new NativeOperation();
        operation._self = GCHandle.Alloc(operation);

        // Pinning rather than `fixed`: the native side goes on using this memory after the call
        // returns, so it has to stay put until the completion, not until the statement ends.
        var arrayBacked = MemoryMarshal.TryGetArray<byte>(buffer, out var segment) && segment.Array is not null;
        var storage = arrayBacked ? segment.Array! : buffer.ToArray();
        var offset = arrayBacked ? segment.Offset : 0;

        operation._buffer = GCHandle.Alloc(storage, GCHandleType.Pinned);

        try
        {
            var pointer = operation._buffer.AddrOfPinnedObject() + offset;
            start(pointer, (nuint)buffer.Length, CallbackPointer, GCHandle.ToIntPtr(operation._self));
        }
        catch
        {
            operation.Release();
            throw;
        }

        await using var registration = cancellationToken.Register(() => onCancel?.Invoke())
            .ConfigureAwait(false);

        ulong result;
        try
        {
            result = await operation._completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (NativeCallException ex)
        {
            throw ex.Translate(what);
        }

        // Only reached when the buffer had to be copied because it was not array-backed, which is
        // rare enough not to be worth avoiding and wrong to skip when it happens.
        if (copyBack && !arrayBacked)
        {
            storage.AsMemory(0, (int)Math.Min(result, (ulong)buffer.Length)).CopyTo(buffer);
        }

        return result;
    }

    /// <summary>Starts a native call over a pinned buffer.</summary>
    internal delegate void BufferedCall(nint buffer, nuint length, nint callback, nint userData);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnComplete(nint userData, int status, ulong value, nint message)
    {
        var handle = GCHandle.FromIntPtr(userData);
        if (handle.Target is not NativeOperation operation)
        {
            return;
        }

        // The message only lives for the duration of this call, so it is copied before anything
        // else can happen.
        var text = message == 0 ? null : Marshal.PtrToStringUTF8(message);

        operation.Release();

        if ((NativeStatus)status == NativeStatus.Ok)
        {
            operation._completion.TrySetResult(value);
        }
        else
        {
            operation._completion.TrySetException(new NativeCallException((NativeStatus)status, text));
        }
    }

    private void Release()
    {
        if (_buffer.IsAllocated)
        {
            _buffer.Free();
        }

        if (_self.IsAllocated)
        {
            _self.Free();
        }
    }
}

/// <summary>What the native side reported, before it is turned into something meaningful.</summary>
internal sealed class NativeCallException : Exception
{
    internal NativeCallException(NativeStatus status, string? message)
        : base(message ?? $"The native transport reported {status}.") => Status = status;

    internal NativeStatus Status { get; }

    /// <summary>Maps a native failure onto the exception the caller should see.</summary>
    internal Exception Translate(string what) => Status switch
    {
        NativeStatus.BindFailed => new IrohException($"{what} failed: {Message}", this),
        NativeStatus.ConnectFailed => new IrohConnectException($"{what} failed: {Message}", this),
        NativeStatus.ConnectionLost => new IrohConnectionLostException($"{what} failed: {Message}", this),
        NativeStatus.StreamClosed => new IrohStreamClosedException($"{what} failed: {Message}", this),
        NativeStatus.EndpointClosed => new EndpointClosedException(),
        NativeStatus.MalformedInput => new IrohProtocolException($"{what} failed: {Message}", this),
        NativeStatus.InvalidArgument => new ArgumentException($"{what} failed: {Message}", this),
        _ => new IrohException($"{what} failed: {Message}", this),
    };
}
