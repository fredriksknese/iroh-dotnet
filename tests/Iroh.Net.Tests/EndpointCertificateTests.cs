using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Iroh.Base;
using Iroh.Net.Tls;
using Xunit;

namespace Iroh.Net.Tests;

public class EndpointNameTests
{
    [Fact]
    public void MatchesIrohsServerName()
    {
        // The snapshot from iroh's own `tls::name` test: the identity behind an all-zero secret
        // key, spelled in the DNSSEC base32 alphabet under the reserved `.invalid` tld.
        var endpointId = SecretKey.FromBytes(new byte[32]).PublicKey;

        Assert.Equal(
            "7dl2ff6emqi2qol3l382krodedij45bn3nh479hqo14a32qpr8kg.iroh.invalid",
            EndpointName.Encode(endpointId));
    }

    [Fact]
    public void RoundTrips()
    {
        var endpointId = SecretKey.Generate().PublicKey;

        Assert.True(EndpointName.TryDecode(EndpointName.Encode(endpointId), out var decoded));
        Assert.Equal(endpointId, decoded);
    }

    [Fact]
    public void RejectsNamesThatAreNotEndpointNames()
    {
        Assert.False(EndpointName.TryDecode(null, out _));
        Assert.False(EndpointName.TryDecode("relay.example.com", out _));
        Assert.False(EndpointName.TryDecode("short.iroh.invalid", out _));
        Assert.False(EndpointName.TryDecode("a.b.iroh.invalid", out _));
    }
}

public class EndpointCertificateTests
{
    [Fact]
    public void CarriesTheEndpointIdentity()
    {
        var key = SecretKey.Generate();
        using var certificate = EndpointCertificate.Create(key);

        Assert.True(EndpointCertificate.TryGetEndpointId(certificate, out var error, out var endpointId));
        Assert.Null(error);
        Assert.Equal(key.PublicKey, endpointId);
    }

    [Fact]
    public void RejectsACertificateWithNoBinding()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=impostor", ecdsa, HashAlgorithmName.SHA256);
        using var plain = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));

        Assert.False(EndpointCertificate.TryGetEndpointId(plain, out var error, out _));
        Assert.Contains("no endpoint identity binding", error, StringComparison.Ordinal);
    }

    [Fact]
    public void RejectsAStolenIdentityBinding()
    {
        // The heart of the identity binding: lifting the extension out of someone else's
        // certificate and pasting it onto your own key must not authenticate you as them,
        // because the signature covers the certificate's own public key.
        var victim = SecretKey.Generate();
        using var victimCertificate = EndpointCertificate.Create(victim);
        var stolenBinding = victimCertificate.Extensions[EndpointCertificate.BindingOid]!;

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=impostor", ecdsa, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(stolenBinding);
        using var forged = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddDays(1));

        Assert.False(EndpointCertificate.TryGetEndpointId(forged, out var error, out _));
        Assert.Contains("does not hold the private key", error, StringComparison.Ordinal);
    }

    [Fact]
    public void RejectsAnExpiredCertificate()
    {
        var key = SecretKey.Generate();
        var issued = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var certificate = EndpointCertificate.Create(key, issued);

        var muchLater = new FakeTimeProvider(issued.GetUtcNow().AddDays(31));

        Assert.False(EndpointCertificate.TryGetEndpointId(certificate, out var error, out _, muchLater));
        Assert.Contains("expired", error, StringComparison.Ordinal);
    }

    [Fact]
    public void CanBeUsedForBothClientAndServerAuthentication()
    {
        // Schannel refuses a certificate for client authentication unless the EKU allows it, and
        // iroh-dotnet presents the same certificate in both roles.
        var key = SecretKey.Generate();
        using var certificate = EndpointCertificate.Create(key);

        var eku = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        var oids = eku.EnhancedKeyUsages.OfType<Oid>().Select(o => o.Value).ToArray();

        Assert.Contains("1.3.6.1.5.5.7.3.1", oids);
        Assert.Contains("1.3.6.1.5.5.7.3.2", oids);
        Assert.True(certificate.HasPrivateKey);
    }
}

/// <summary>A minimal fixed clock, so time-dependent behaviour is tested without sleeping.</summary>
internal sealed class FakeTimeProvider(DateTimeOffset now) : TimeProvider
{
    public override DateTimeOffset GetUtcNow() => now;
}
