using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Virsimo.Iroh.Net.Native;

/// <summary>
/// A handle to something the native transport owns.
/// </summary>
/// <remarks>
/// A <see cref="SafeHandle"/> rather than a raw pointer, because operations run on native threads
/// and a finalizer racing a call in flight is exactly the bug this type exists to prevent: while
/// anything is inside <see cref="SafeHandle.DangerousAddRef"/> the handle cannot be released.
/// </remarks>
internal abstract class NativeHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    private protected NativeHandle()
        : base(ownsHandle: true)
    {
    }

    private protected NativeHandle(nint value)
        : base(ownsHandle: true) => SetHandle(value);

    /// <summary>
    /// Runs <paramref name="action"/> with the raw pointer, keeping the handle alive throughout.
    /// </summary>
    /// <exception cref="ObjectDisposedException">The handle has already been released.</exception>
    internal void Use(Action<nint> action)
    {
        var added = false;
        try
        {
            DangerousAddRef(ref added);
            if (!added)
            {
                throw new ObjectDisposedException(GetType().Name);
            }

            action(handle);
        }
        finally
        {
            if (added)
            {
                DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Runs <paramref name="func"/> with the raw pointer, keeping the handle alive throughout.
    /// </summary>
    internal T Use<T>(Func<nint, T> func)
    {
        var added = false;
        try
        {
            DangerousAddRef(ref added);
            if (!added)
            {
                throw new ObjectDisposedException(GetType().Name);
            }

            return func(handle);
        }
        finally
        {
            if (added)
            {
                DangerousRelease();
            }
        }
    }
}

/// <summary>A bound endpoint.</summary>
internal sealed class NativeEndpointHandle : NativeHandle
{
    internal NativeEndpointHandle(nint value)
        : base(value)
    {
    }

    protected override bool ReleaseHandle()
    {
        NativeMethods.iroh_endpoint_free(handle);
        return true;
    }
}

/// <summary>A connection to a peer.</summary>
internal sealed class NativeConnectionHandle : NativeHandle
{
    internal NativeConnectionHandle(nint value)
        : base(value)
    {
    }

    protected override bool ReleaseHandle()
    {
        NativeMethods.iroh_connection_free(handle);
        return true;
    }
}

/// <summary>A bidirectional stream.</summary>
internal sealed class NativeStreamHandle : NativeHandle
{
    internal NativeStreamHandle(nint value)
        : base(value)
    {
    }

    protected override bool ReleaseHandle()
    {
        NativeMethods.iroh_stream_free(handle);
        return true;
    }
}
