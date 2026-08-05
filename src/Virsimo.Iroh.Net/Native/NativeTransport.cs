using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Net.Native;

/// <summary>
/// Checks that the native transport is present and is the one this assembly was built against.
/// </summary>
/// <remarks>
/// A missing or mismatched native library fails at the first P/Invoke with a
/// <see cref="DllNotFoundException"/> or something stranger. Asking once, at bind time, turns that
/// into a message that says which library is missing and where it was supposed to come from.
/// </remarks>
internal static class NativeTransport
{
    private static readonly Lazy<Exception?> Probe = new(Check, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>Throws unless the native transport can be used.</summary>
    internal static void EnsureUsable()
    {
        if (Probe.Value is { } failure)
        {
            throw failure;
        }
    }

    private static Exception? Check()
    {
        uint version;
        try
        {
            version = NativeMethods.iroh_abi_version();
        }
        catch (DllNotFoundException ex)
        {
            return new IrohException(
                $"The native transport library '{NativeMethods.Library}' could not be loaded. It ships " +
                "in the NuGet package under runtimes/<rid>/native; in a source build, run " +
                "`cargo build --release` in native/iroh-quic-ffi and put the result next to the " +
                "application.",
                ex);
        }
        catch (EntryPointNotFoundException ex)
        {
            return new IrohException(
                $"The native transport library '{NativeMethods.Library}' was loaded but is not the one " +
                "this build expects.",
                ex);
        }

        if (version != NativeMethods.ExpectedAbiVersion)
        {
            return new IrohException(
                $"The native transport library implements ABI version {version}, but this build " +
                $"expects {NativeMethods.ExpectedAbiVersion}. The managed and native halves came from " +
                "different builds.");
        }

        return null;
    }
}
