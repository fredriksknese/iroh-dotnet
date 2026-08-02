namespace Iroh.Base;

/// <summary>
/// The URL of a relay server.
/// </summary>
/// <remarks>
/// Construction normalizes the host by stripping a trailing dot. A fully-qualified name such as
/// <c>use1-1.relay.example.com.</c> is legal DNS and resolves fine, but Windows certificate
/// verification rejects the resulting name mismatch — the bug upstream hit in
/// n0-computer/iroh#4448. Normalizing once, here, keeps every consumer out of that trap.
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

        Uri = Normalize(uri);
    }

    /// <summary>Creates a relay URL from its text form.</summary>
    public RelayUrl(string url)
        : this(new Uri(url, UriKind.Absolute))
    {
    }

    /// <summary>The normalized URI.</summary>
    public Uri Uri { get; }

    /// <summary>The relay host, with any trailing dot removed.</summary>
    public string Host => Uri.Host;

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

    private static Uri Normalize(Uri uri)
    {
        var host = uri.Host;
        if (!host.EndsWith('.'))
        {
            return uri;
        }

        var builder = new UriBuilder(uri) { Host = host.TrimEnd('.') };
        return builder.Uri;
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
