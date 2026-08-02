using System.Net;
using Iroh.Base;
using Iroh.Net.Disco;
using Xunit;

namespace Iroh.Net.Tests;

public class DiscoMessageTests
{
    [Fact]
    public void PingRoundTripsAndIsAuthenticated()
    {
        var key = SecretKey.Generate();
        var encoded = DiscoMessage.Ping(key.PublicKey, 42).Encode(key);

        Assert.True(DiscoMessage.IsDisco(encoded));
        Assert.True(DiscoMessage.TryDecode(encoded, out var decoded));
        Assert.Equal(DiscoMessageType.Ping, decoded.Type);
        Assert.Equal(key.PublicKey, decoded.Sender);
        Assert.Equal(42ul, decoded.TransactionId);
    }

    [Fact]
    public void PongCarriesTheObservedAddress()
    {
        var key = SecretKey.Generate();
        var observed = new IPEndPoint(IPAddress.Parse("198.51.100.4"), 1234);

        Assert.True(DiscoMessage.TryDecode(DiscoMessage.Pong(key.PublicKey, 7, observed).Encode(key), out var decoded));
        Assert.Equal(observed, decoded.ObservedAddress);
    }

    [Fact]
    public void CallMeMaybeCarriesCandidates()
    {
        var key = SecretKey.Generate();
        IReadOnlyList<IPEndPoint> candidates =
        [
            new(IPAddress.Parse("192.168.1.5"), 41641),
            new(IPAddress.IPv6Loopback, 41641),
        ];

        Assert.True(DiscoMessage.TryDecode(
            DiscoMessage.CallMeMaybe(key.PublicKey, candidates).Encode(key),
            out var decoded));

        Assert.Equal(candidates, decoded.Candidates);
    }

    [Fact]
    public void ATamperedMessageIsRejected()
    {
        // Disco messages travel unencrypted on a shared socket, so the signature is the only
        // thing stopping an observer from steering a peer at an address of its choosing.
        var key = SecretKey.Generate();
        var encoded = DiscoMessage.Ping(key.PublicKey, 1).Encode(key);

        encoded[^1] ^= 0xff;

        Assert.False(DiscoMessage.TryDecode(encoded, out _));
    }

    [Fact]
    public void AMessageSignedByAnotherKeyIsRejected()
    {
        var claimed = SecretKey.Generate();
        var actual = SecretKey.Generate();

        // Claim someone else's identity, sign with our own key.
        var encoded = DiscoMessage.Ping(claimed.PublicKey, 1).Encode(actual);

        Assert.False(DiscoMessage.TryDecode(encoded, out _));
    }

    [Fact]
    public void QuicTrafficIsNotMistakenForDisco()
    {
        // The two share a socket, so this distinction has to be reliable.
        Assert.False(DiscoMessage.IsDisco([0xc0, 0x00, 0x00, 0x00, 0x01]));
        Assert.False(DiscoMessage.IsDisco([]));
        Assert.False(DiscoMessage.TryDecode("not a disco packet at all, honestly"u8, out _));
    }
}

public class AddressFilterTests
{
    [Fact]
    public void KeepsLocalAddressesByDefault()
    {
        // n0-computer/iroh#3457 and #3541: discarding these is what breaks LAN and same-host peers.
        var filter = new AddressFilter();

        Assert.True(filter.IsAllowed(new IPEndPoint(IPAddress.Loopback, 1)));
        Assert.True(filter.IsAllowed(new IPEndPoint(IPAddress.Parse("192.168.1.20"), 1)));
        Assert.True(filter.IsAllowed(new IPEndPoint(IPAddress.Parse("169.254.3.4"), 1)));
        Assert.True(filter.IsAllowed(new IPEndPoint(IPAddress.Parse("100.64.7.7"), 1)));
        Assert.True(filter.IsAllowed(new IPEndPoint(IPAddress.Parse("203.0.113.9"), 1)));
    }

    [Fact]
    public void RelayOnlyStillHonoursExplicitlyConfiguredAddresses()
    {
        // The trap reported against upstream in n0-computer/iroh#4424: an operator sets an
        // external address, and the default publisher filter silently drops it.
        var external = new IPEndPoint(IPAddress.Parse("203.0.113.50"), 4433);
        var filter = AddressFilter.RelayOnly();
        filter.AlwaysAllow.Add(external);

        Assert.False(filter.IsAllowed(new IPEndPoint(IPAddress.Parse("203.0.113.51"), 4433)));
        Assert.True(filter.IsAllowed(external));
    }

    [Fact]
    public void ApplyRemovesDuplicates()
    {
        // n0-computer/iroh#4253: the same transport address must not become two paths.
        var filter = new AddressFilter();
        var address = new IPEndPoint(IPAddress.Parse("192.168.1.20"), 1);

        Assert.Single(filter.Apply([address, new IPEndPoint(IPAddress.Parse("192.168.1.20"), 1)]));
    }
}
