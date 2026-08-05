using System.Runtime.InteropServices;

namespace Virsimo.Iroh.Net.Native;

/// <summary>
/// An array of nul-terminated strings in unmanaged memory, for the length of a native call.
/// </summary>
internal sealed class NativeStringArray : IDisposable
{
    private readonly nint[] _strings;
    private readonly nint _array;

    internal NativeStringArray(IReadOnlyList<string> values)
    {
        _strings = new nint[values.Count];
        for (var i = 0; i < values.Count; i++)
        {
            _strings[i] = Marshal.StringToCoTaskMemUTF8(values[i]);
        }

        _array = values.Count == 0 ? 0 : Marshal.AllocCoTaskMem(nint.Size * values.Count);
        for (var i = 0; i < values.Count; i++)
        {
            Marshal.WriteIntPtr(_array, i * nint.Size, _strings[i]);
        }
    }

    /// <summary>The array of pointers, or null when there are no strings.</summary>
    internal nint Pointer => _array;

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var value in _strings)
        {
            Marshal.FreeCoTaskMem(value);
        }

        if (_array != 0)
        {
            Marshal.FreeCoTaskMem(_array);
        }
    }
}

/// <summary>
/// An array of byte strings pinned for the length of a native call.
/// </summary>
internal sealed class NativeByteStrings : IDisposable
{
    private readonly GCHandle[] _pins;
    private readonly NativeBytes[] _entries;
    private GCHandle _entriesPin;

    internal NativeByteStrings(IReadOnlyList<byte[]> values)
    {
        _pins = new GCHandle[values.Count];
        _entries = new NativeBytes[values.Count];

        for (var i = 0; i < values.Count; i++)
        {
            _pins[i] = GCHandle.Alloc(values[i], GCHandleType.Pinned);
            _entries[i] = new NativeBytes
            {
                Ptr = _pins[i].AddrOfPinnedObject(),
                Len = (nuint)values[i].Length,
            };
        }

        if (values.Count > 0)
        {
            _entriesPin = GCHandle.Alloc(_entries, GCHandleType.Pinned);
        }
    }

    /// <summary>The entries, or null when there are none.</summary>
    internal nint Pointer => _entriesPin.IsAllocated ? _entriesPin.AddrOfPinnedObject() : 0;

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var pin in _pins)
        {
            if (pin.IsAllocated)
            {
                pin.Free();
            }
        }

        if (_entriesPin.IsAllocated)
        {
            _entriesPin.Free();
        }
    }
}
