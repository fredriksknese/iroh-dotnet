using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net.Tls;
using Xunit;

namespace Virsimo.Iroh.Net.Tests;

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
