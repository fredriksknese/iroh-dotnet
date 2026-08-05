using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Iroh.Base;
using Iroh.Base.Coding;

namespace Iroh.Net.Tls;

/// <summary>
/// Binds an <see cref="EndpointId"/> to a TLS certificate, so a QUIC handshake authenticates the
/// peer's identity rather than a hostname.
/// </summary>
/// <remarks>
/// <para>
/// Upstream iroh uses TLS raw public keys (RFC 7250) carrying the Ed25519 endpoint key directly.
/// .NET's QUIC stack offers no way to do that, and on Windows MsQuic runs on Schannel, which will
/// not accept an Ed25519 certificate at all. iroh-dotnet therefore presents a self-signed
/// <b>ECDSA P-256</b> certificate — a key type every platform TLS stack supports — and carries the
/// real identity in a certificate extension:
/// </para>
/// <list type="bullet">
///   <item><description>the endpoint's public key, and</description></item>
///   <item><description>a signature by the endpoint's private key over the certificate's own
///   SubjectPublicKeyInfo.</description></item>
/// </list>
/// <para>
/// That signature is what makes the binding sound: it proves the holder of the endpoint identity
/// chose this exact TLS key, so an attacker cannot present someone else's identity with a key they
/// control. This is the reason iroh-dotnet is not wire-compatible with Rust iroh.
/// </para>
/// </remarks>
public static class EndpointCertificate
{
    /// <summary>OID of the extension carrying the endpoint identity binding.</summary>
    public const string BindingOid = "1.3.6.1.4.1.60541.1.1";

    private const byte BindingVersion = 1;

    private static ReadOnlySpan<byte> BindingContext => "iroh-dotnet/endpoint-binding/1"u8;

    private static readonly Oid ServerAuthenticationOid = new("1.3.6.1.5.5.7.3.1");
    private static readonly Oid ClientAuthenticationOid = new("1.3.6.1.5.5.7.3.2");

    /// <summary>
    /// Creates a self-signed certificate bound to <paramref name="secretKey"/>.
    /// </summary>
    /// <remarks>
    /// The caller owns the returned certificate and should dispose it when the endpoint closes.
    /// </remarks>
    public static X509Certificate2 Create(SecretKey secretKey, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(secretKey);
        timeProvider ??= TimeProvider.System;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = secretKey.PublicKey.ToString();
        var request = new CertificateRequest($"CN={subject}", ecdsa, HashAlgorithmName.SHA256);

        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(
            certificateAuthority: false,
            hasPathLengthConstraint: false,
            pathLengthConstraint: 0,
            critical: true));

        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement,
            critical: true));

        // Schannel refuses to use a certificate for client authentication unless the EKU says so,
        // and the same certificate serves both roles here.
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [ServerAuthenticationOid, ClientAuthenticationOid],
            critical: false));

        var subjectAlternativeName = new SubjectAlternativeNameBuilder();
        subjectAlternativeName.AddDnsName(EndpointName.Encode(secretKey.PublicKey));
        request.CertificateExtensions.Add(subjectAlternativeName.Build());

        var spki = ecdsa.ExportSubjectPublicKeyInfo();
        request.CertificateExtensions.Add(new X509Extension(
            new Oid(BindingOid),
            BuildBinding(secretKey, spki),
            critical: false));

        var now = timeProvider.GetUtcNow();
        using var selfSigned = request.CreateSelfSigned(now.AddHours(-1), now.AddDays(30));
        return MakeUsableForTls(selfSigned);
    }

    /// <summary>
    /// Extracts and verifies the endpoint identity a certificate claims.
    /// </summary>
    /// <returns>
    /// True when the certificate carries a well-formed binding whose signature matches its own
    /// public key, and the certificate is currently within its validity period.
    /// </returns>
    public static bool TryGetEndpointId(
        X509Certificate2? certificate,
        [NotNullWhen(false)] out string? error,
        out EndpointId endpointId,
        TimeProvider? timeProvider = null)
    {
        endpointId = default;
        timeProvider ??= TimeProvider.System;

        if (certificate is null)
        {
            error = "The peer presented no certificate.";
            return false;
        }

        var now = timeProvider.GetUtcNow();
        if (now < certificate.NotBefore.ToUniversalTime() - TimeSpan.FromMinutes(5))
        {
            error = $"The peer's certificate is not valid until {certificate.NotBefore:O}.";
            return false;
        }

        if (now > certificate.NotAfter.ToUniversalTime() + TimeSpan.FromMinutes(5))
        {
            error = $"The peer's certificate expired at {certificate.NotAfter:O}.";
            return false;
        }

        var extension = certificate.Extensions[BindingOid];
        if (extension is null)
        {
            error = "The peer's certificate carries no endpoint identity binding.";
            return false;
        }

        EndpointId claimed;
        string schemeName;
        byte[] signature;
        try
        {
            var reader = new BufferReader(extension.RawData);
            var version = reader.ReadByte();
            if (version != BindingVersion)
            {
                error = $"Unsupported endpoint binding version {version}.";
                return false;
            }

            schemeName = reader.ReadString();
            claimed = reader.ReadEndpointId();
            signature = reader.ReadByteString().ToArray();
        }
        catch (IrohProtocolException ex)
        {
            error = $"The endpoint identity binding is malformed: {ex.Message}";
            return false;
        }

        var scheme = ResolveScheme(schemeName);
        if (scheme is null)
        {
            error = $"Unknown signature scheme '{schemeName}'.";
            return false;
        }

        byte[] spki;
        try
        {
            spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        }
        catch (CryptographicException ex)
        {
            error = $"The peer's certificate has an unusable public key: {ex.Message}";
            return false;
        }

        if (!scheme.Verify(claimed.Span, BuildSignedMessage(spki), signature))
        {
            error = "The endpoint identity binding signature does not match the certificate key. " +
                    "The peer does not hold the private key for the identity it claimed.";
            return false;
        }

        endpointId = claimed;
        error = null;
        return true;
    }

    private static byte[] BuildBinding(SecretKey secretKey, byte[] spki)
    {
        var signature = secretKey.Sign(BuildSignedMessage(spki));

        var writer = new BufferWriter(128);
        writer.WriteByte(BindingVersion);
        writer.WriteString(secretKey.Scheme.Name);
        writer.WriteEndpointId(secretKey.PublicKey);
        writer.WriteByteString(signature);
        return writer.ToArray();
    }

    private static byte[] BuildSignedMessage(byte[] spki)
    {
        // Domain-separated so a signature produced here can never be replayed as some other
        // signature the endpoint key makes elsewhere.
        var digest = SHA256.HashData(spki);
        var message = new byte[BindingContext.Length + digest.Length];
        BindingContext.CopyTo(message);
        digest.CopyTo(message.AsSpan(BindingContext.Length));
        return message;
    }

    private static ISignatureScheme? ResolveScheme(string name) =>
        name == Ed25519SignatureScheme.Instance.Name ? Ed25519SignatureScheme.Instance : null;

    private static X509Certificate2 MakeUsableForTls(X509Certificate2 certificate)
    {
        // Schannel cannot use a certificate whose private key lives only in memory, so on Windows
        // the key has to round-trip through a PKCS#12 blob into a key container. Everywhere else
        // an ephemeral key is both sufficient and cleaner.
        Span<byte> passwordBytes = stackalloc byte[32];
        RandomNumberGenerator.Fill(passwordBytes);
        var password = Convert.ToBase64String(passwordBytes);

        var pkcs12 = certificate.Export(X509ContentType.Pkcs12, password);
        try
        {
            var flags = OperatingSystem.IsWindows()
                ? X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable
                : X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable;

            return X509CertificateLoader.LoadPkcs12(pkcs12, password, flags);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs12);
        }
    }
}
