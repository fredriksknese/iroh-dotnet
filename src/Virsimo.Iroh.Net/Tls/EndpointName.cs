using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Net.Tls;

/// <summary>
/// The TLS server name an endpoint is known by: its identity as a DNS name under
/// <c>.iroh.invalid</c>.
/// </summary>
/// <remarks>
/// <para>
/// A constant name would put every session ticket a client collects into one cache bucket, so
/// iroh derives the name from the endpoint identity instead. Hex would need 64 characters, one
/// more than a DNS label allows, which is why the identity is spelled in
/// <see cref="Base32Dnssec"/>.
/// </para>
/// <para>
/// The <c>.invalid</c> TLD is reserved by RFC 2606 and never resolves, unlike <c>.localhost</c>,
/// which is allowed to resolve to a loopback address.
/// </para>
/// </remarks>
public static class EndpointName
{
    /// <summary>The suffix every endpoint name ends in.</summary>
    public const string Suffix = ".iroh.invalid";

    /// <summary>Renders <paramref name="endpointId"/> as a TLS server name.</summary>
    public static string Encode(EndpointId endpointId) => Base32Dnssec.Encode(endpointId.Span) + Suffix;

    /// <summary>Recovers the identity from a name produced by <see cref="Encode"/>.</summary>
    public static bool TryDecode(string? name, out EndpointId endpointId)
    {
        endpointId = default;

        if (name is null || !name.EndsWith(Suffix, StringComparison.Ordinal))
        {
            return false;
        }

        var label = name.AsSpan(0, name.Length - Suffix.Length);
        if (label.Contains('.') ||
            !Base32Dnssec.TryDecode(label, out var decoded) ||
            decoded.Length != EndpointId.Size)
        {
            return false;
        }

        endpointId = new EndpointId(decoded);
        return true;
    }
}
