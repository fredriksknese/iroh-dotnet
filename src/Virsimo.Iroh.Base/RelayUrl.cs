namespace Virsimo.Iroh.Base;

/// <summary>
/// The URL of a relay server.
/// </summary>
/// <remarks>
/// <para>
/// The url is kept exactly as given, because it goes on the wire verbatim inside addresses and
/// tickets: iroh serializes a <c>RelayUrl</c> as its text, so trimming anything here would produce
/// bytes that no longer match the ticket a Rust endpoint issued for the same relay.
/// </para>
/// <para>
/// A fully-qualified name such as <c>use1-1.relay.example.com.</c> is legal DNS and resolves fine,
/// but Windows certificate verification rejects the resulting name mismatch — the bug upstream hit
/// in n0-computer/iroh#4448. <see cref="TlsHost"/> is the trailing-dot-free host to hand to a TLS
/// stack, which keeps every consumer out of that trap without touching the encoded form.
/// </para>
/// </remarks>
public sealed class RelayUrl : IEquatable<RelayUrl>
{
    /// <summary>Creates a relay URL from an absolute http or https URI.</summary>
    public RelayUrl(Uri uri)
    {
        ArgumentNullException.ThrowIfNull(uri);

        if (!uri.IsAbsoluteUri)
        {
            throw new ArgumentException("A relay url must be absolute.", nameof(uri));
        }

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            throw new ArgumentException($"A relay url must be http or https, got '{uri.Scheme}'.", nameof(uri));
        }

        Uri = uri;
    }

    /// <summary>Creates a relay URL from its text form.</summary>
    public RelayUrl(string url)
        : this(new Uri(url, UriKind.Absolute))
    {
    }

    /// <summary>The normalized URI.</summary>
    public Uri Uri { get; }

    /// <summary>The relay host, exactly as it appears in the url.</summary>
    public string Host => Uri.Host;

    /// <summary>The host to present to a TLS stack, with any trailing dot removed.</summary>
    public string TlsHost => Uri.Host.TrimEnd('.');

    /// <summary>Whether the relay is contacted over TLS.</summary>
    public bool IsSecure => Uri.Scheme == Uri.UriSchemeHttps;

    /// <summary>Parses a relay URL, returning false instead of throwing.</summary>
    public static bool TryParse(string? url, out RelayUrl? relayUrl)
    {
        relayUrl = null;
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        relayUrl = new RelayUrl(uri);
        return true;
    }

    /// <inheritdoc/>
    public bool Equals(RelayUrl? other) => other is not null && Uri == other.Uri;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as RelayUrl);

    /// <inheritdoc/>
    public override int GetHashCode() => Uri.GetHashCode();

    /// <inheritdoc/>
    public override string ToString() => Uri.ToString();
}
