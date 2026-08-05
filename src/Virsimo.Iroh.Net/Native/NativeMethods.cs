using System.Runtime.InteropServices;

namespace Virsimo.Iroh.Net.Native;

/// <summary>How an operation ended, mirroring the native <c>Status</c> enum.</summary>
internal enum NativeStatus
{
    Ok = 0,
    Other = 1,
    InvalidArgument = 2,
    BindFailed = 3,
    ConnectFailed = 4,
    ConnectionLost = 5,
    StreamClosed = 6,
    EndpointClosed = 7,
    BufferTooSmall = 8,
    MalformedInput = 9,
}

/// <summary>Where an endpoint looks up peers it has only an identity for.</summary>
internal enum NativeAddressLookup
{
    /// <summary>Nowhere: an address must carry everything needed to dial it.</summary>
    None = 0,

    /// <summary>n0's DNS and pkarr services, which is what iroh uses by default.</summary>
    N0 = 1,
}

/// <summary>Which relays an endpoint uses.</summary>
internal enum NativeRelayMode
{
    /// <summary>None, so only direct paths are available.</summary>
    Disabled = 0,

    /// <summary>n0's production relays.</summary>
    Default = 1,

    /// <summary>n0's staging relays.</summary>
    Staging = 2,

    /// <summary>The relays the caller named.</summary>
    Custom = 3,
}

/// <summary>A borrowed byte string, matching the native <c>IrohBytes</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct NativeBytes
{
    public nint Ptr;
    public nuint Len;
}

/// <summary>Everything needed to bind an endpoint, matching the native options struct.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct NativeEndpointOptions
{
    public nint SecretKey;
    public nint Alpns;
    public nuint AlpnCount;
    public uint RelayMode;
    public nint RelayUrls;
    public nuint RelayUrlCount;
    public uint AddressLookup;
    public nint BindAddrs;
    public nuint BindAddrCount;
}

/// <summary>
/// The transport's C ABI.
/// </summary>
/// <remarks>
/// <para>
/// Every call that can block takes a callback and an opaque pointer and fires exactly once, which
/// is what <see cref="NativeOperation"/> turns back into a <see cref="Task"/>.
/// </para>
/// <para>
/// Handles are reference counted on the native side. A handle freed while an operation on it is
/// still outstanding is safe: the operation holds its own reference and the memory goes when the
/// last one does.
/// </para>
/// </remarks>
internal static partial class NativeMethods
{
    /// <summary>The name of the native library, without any platform prefix or extension.</summary>
    internal const string Library = "iroh_quic_ffi";

    /// <summary>The ABI this assembly was written against.</summary>
    internal const uint ExpectedAbiVersion = 1;

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial uint iroh_abi_version();

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_bind(
        nint options,
        nint callback,
        nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_accept(nint endpoint, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_connect(
        nint endpoint,
        nint addr,
        nuint addrLen,
        nint alpn,
        nuint alpnLen,
        nint callback,
        nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_online(nint endpoint, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_close(nint endpoint, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_endpoint_id(nint endpoint, nint @out);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_endpoint_addr(
        nint endpoint,
        nint @out,
        nuint capacity,
        nint needed);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_endpoint_free(nint endpoint);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_connection_open_bi(nint connection, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_connection_accept_bi(nint connection, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_connection_closed(nint connection, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_connection_remote_id(nint connection, nint @out);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_connection_alpn(
        nint connection,
        nint @out,
        nuint capacity,
        nint needed);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_connection_close(
        nint connection,
        uint errorCode,
        nint reason,
        nuint reasonLen);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_connection_free(nint connection);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_stream_read(
        nint stream,
        nint buf,
        nuint len,
        nint callback,
        nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_stream_write(
        nint stream,
        nint buf,
        nuint len,
        nint callback,
        nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_stream_finish(nint stream, nint callback, nint userData);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial int iroh_stream_abort(nint stream, uint errorCode);

    [LibraryImport(Library)]
    [UnmanagedCallConv(CallConvs = [typeof(System.Runtime.CompilerServices.CallConvCdecl)])]
    internal static partial void iroh_stream_free(nint stream);
}
