using System.Runtime.InteropServices;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Net.Native;

/// <summary>
/// Reads a variable-length value out of the native transport.
/// </summary>
/// <remarks>
/// The native side never allocates on the caller's behalf, so anything of unknown length is
/// fetched twice: once to ask how big it is, once to read it. That costs a call and saves both
/// sides an ownership rule about who frees what.
/// </remarks>
internal static class NativeBuffer
{
    /// <summary>Starts a native read with the given buffer, returning a status code.</summary>
    internal delegate int Reader(nint buffer, nuint capacity, nint needed);

    /// <summary>Reads a value whose length is not known in advance.</summary>
    /// <exception cref="IrohException">The native side reported a failure.</exception>
    internal static byte[] Read(Reader read, string what)
    {
        var lengths = new nuint[1];
        var lengthsPin = GCHandle.Alloc(lengths, GCHandleType.Pinned);

        try
        {
            return Read(read, what, lengths, lengthsPin.AddrOfPinnedObject());
        }
        finally
        {
            lengthsPin.Free();
        }
    }

    private static byte[] Read(Reader read, string what, nuint[] lengths, nint needed)
    {
        var status = (NativeStatus)read(0, 0, needed);
        var length = lengths[0];

        if (status == NativeStatus.Ok && length == 0)
        {
            return [];
        }

        if (status is not (NativeStatus.Ok or NativeStatus.BufferTooSmall))
        {
            throw new IrohException($"The native transport could not report {what} ({status}).");
        }

        var buffer = new byte[length];
        var bufferPin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            status = (NativeStatus)read(bufferPin.AddrOfPinnedObject(), (nuint)buffer.Length, needed);
        }
        finally
        {
            bufferPin.Free();
        }

        if (status != NativeStatus.Ok)
        {
            throw new IrohException($"The native transport could not report {what} ({status}).");
        }

        return buffer;
    }
}
