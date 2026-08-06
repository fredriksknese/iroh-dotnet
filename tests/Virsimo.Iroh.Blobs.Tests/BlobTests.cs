using System.Net;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Blobs.Protocol;
using Virsimo.Iroh.Net;
using Virsimo.Iroh.Net.Protocol;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

public class Blake3Tests
{
    /// <summary>
    /// Input for the official BLAKE3 test vectors: bytes 0..250 repeating.
    /// </summary>
    private static byte[] TestInput(int length)
    {
        var input = new byte[length];
        for (var i = 0; i < length; i++)
        {
            input[i] = (byte)(i % 251);
        }

        return input;
    }

    [Theory]
    // From the reference implementation's test_vectors.json. These cover a single block, a full
    // chunk, the two-chunk boundary, and a deeper tree — the cases where the tree shape rules
    // actually bite.
    [InlineData(0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")]
    [InlineData(1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213")]
    [InlineData(63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b")]
    [InlineData(64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98")]
    [InlineData(1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11")]
    [InlineData(1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")]
    [InlineData(1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")]
    [InlineData(2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a")]
    [InlineData(2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030")]
    [InlineData(3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2")]
    [InlineData(3073, "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3")]
    [InlineData(4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969")]
    [InlineData(4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995")]
    [InlineData(8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63")]
    [InlineData(16384, "f875d6646de28985646f34ee13be9a576fd515f76b5b0a26bb324735041ddde4")]
    [InlineData(31744, "62b6960e1a44bcc1eb1a611a8d6235b6b4b78f32e7abc4fb4c6cdcce94895c47")]
    [InlineData(102400, "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085")]
    public void MatchesTheOfficialTestVectors(int length, string expected)
    {
        var actual = Convert.ToHexStringLower(Blake3.Hash(TestInput(length)));

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void HashesAreStableAcrossCallShapes()
    {
        var input = TestInput(5000);

        Assert.Equal(Blake3.Hash(input), Blake3.Hash(input.AsSpan()));
        Assert.Equal(Hash.Of(input), new Hash(Blake3.Hash(input)));
    }
}

public class VerifiedStreamTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Data(int length)
    {
        var data = new byte[length];
        Random.Shared.NextBytes(data);
        return data;
    }

    [Theory]
    // The sizes where the tree changes shape: nothing, part of a chunk, a chunk, more than a chunk,
    // exactly a chunk group, one byte past one, and a blob deep enough to have several levels.
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(4096)]
    [InlineData(16_384)]
    [InlineData(16_385)]
    [InlineData(32_768)]
    [InlineData(70_000)]
    public async Task RoundTripsAtEverySignificantSize(int length)
    {
        var data = Data(length);
        var hash = Hash.Of(data);

        using var encoded = new MemoryStream(VerifiedStream.Encode(data));
        var decoded = await VerifiedStream.DecodeAsync(encoded, hash, Ct);

        Assert.Equal(data, decoded);
    }

    [Fact]
    public async Task ATamperedByteIsRejected()
    {
        // The whole point of verified streaming: a provider cannot substitute content for a hash
        // you asked for, no matter where in the blob it cheats.
        var data = Data(100_000);
        var hash = Hash.Of(data);
        var encoded = VerifiedStream.Encode(data);

        // Somewhere in the middle, well past the tree nodes at the front.
        encoded[encoded.Length / 2] ^= 0xff;

        using var stream = new MemoryStream(encoded);
        var failure = await Assert.ThrowsAsync<IrohProtocolException>(
            () => VerifiedStream.DecodeAsync(stream, hash, Ct));

        Assert.Contains("Verification failed", failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ATamperedTreeNodeIsRejected()
    {
        // Two chunk groups, which is the smallest blob that has a node above the leaves at all.
        var data = Data(32_768);
        var hash = Hash.Of(data);
        var encoded = VerifiedStream.Encode(data);

        // Byte 8 is the first chaining value of the root node.
        encoded[8] ^= 0xff;

        using var stream = new MemoryStream(encoded);
        var failure = await Assert.ThrowsAsync<IrohProtocolException>(
            () => VerifiedStream.DecodeAsync(stream, hash, Ct));

        Assert.Contains("tree node", failure.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AskingForADifferentHashFails()
    {
        var data = Data(2048);
        using var stream = new MemoryStream(VerifiedStream.Encode(data));

        await Assert.ThrowsAsync<IrohProtocolException>(
            () => VerifiedStream.DecodeAsync(stream, Hash.Of("something else"u8), Ct));
    }

    [Fact]
    public async Task ATruncatedStreamFails()
    {
        var data = Data(4096);
        var hash = Hash.Of(data);
        var encoded = VerifiedStream.Encode(data);

        using var stream = new MemoryStream(encoded[..(encoded.Length / 2)]);
        await Assert.ThrowsAsync<IrohProtocolException>(() => VerifiedStream.DecodeAsync(stream, hash, Ct));
    }
}

public class BlobTransferTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void SpeaksIrohsAlpn()
    {
        // Not cosmetic. This says the payload behind it is iroh's too, and a Rust peer will take it
        // at its word rather than failing at the handshake.
        Assert.Equal("/iroh-bytes/4", BlobsProtocol.Alpn);
    }

    [Fact]
    public async Task ABlobTransfersBetweenTwoEndpoints()
    {
        var store = new MemoryBlobStore();
        var payload = new byte[100_000];
        Random.Shared.NextBytes(payload);
        var hash = store.Add(payload);

        var providerOptions = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        providerOptions.Alpns.Add(BlobsProtocol.Alpn);

        await using var provider = await Endpoint.BindAsync(providerOptions, Ct);
        await using var router = Router.Create(provider)
            .Accept(BlobsProtocol.Alpn, new BlobsProtocol(store))
            .Spawn();

        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        var address = new EndpointAddr(
            provider.EndpointId,
            [new IPEndPoint(IPAddress.Loopback, provider.Address.DirectAddresses[0].Port)]);

        var fetched = await BlobsProtocol.GetAsync(fetcher, address, hash, Ct);

        Assert.Equal(payload, fetched);
        Assert.Equal(hash, Hash.Of(fetched));
    }

    [Fact]
    public async Task OneRequestFetchesASequenceAndEverythingInIt()
    {
        // What the sequence form of a request is for: the provider walks from the sequence blob into
        // its members without another round trip, and the requester learns the member hashes from
        // the sequence it has just verified.
        var store = new MemoryBlobStore();
        ReadOnlyMemory<byte>[] members = ["first"u8.ToArray(), "second"u8.ToArray(), "third"u8.ToArray()];
        var sequenceHash = HashSeq.Store(store, members);

        var providerOptions = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        providerOptions.Alpns.Add(BlobsProtocol.Alpn);

        await using var provider = await Endpoint.BindAsync(providerOptions, Ct);
        await using var router = Router.Create(provider)
            .Accept(BlobsProtocol.Alpn, new BlobsProtocol(store))
            .Spawn();

        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        var address = new EndpointAddr(
            provider.EndpointId,
            [new IPEndPoint(IPAddress.Loopback, provider.Address.DirectAddresses[0].Port)]);

        await using var connection = await fetcher.ConnectAsync(address, BlobsProtocol.Alpn, Ct);
        var blobs = await BlobsProtocol.GetAsync(connection, BlobsGetRequest.All(sequenceHash), Ct);

        Assert.Equal(4, blobs.Count);
        Assert.Equal(new HashSeq(members.Select(m => Hash.Of(m.Span))).Encode(), blobs[0]);
        Assert.Equal(members.Select(m => m.ToArray()), blobs.Skip(1));
    }

    [Fact]
    public async Task AskingForAMissingBlobSaysSo()
    {
        var providerOptions = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        providerOptions.Alpns.Add(BlobsProtocol.Alpn);

        await using var provider = await Endpoint.BindAsync(providerOptions, Ct);
        await using var router = Router.Create(provider)
            .Accept(BlobsProtocol.Alpn, new BlobsProtocol(new MemoryBlobStore()))
            .Spawn();

        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        var address = new EndpointAddr(
            provider.EndpointId,
            [new IPEndPoint(IPAddress.Loopback, provider.Address.DirectAddresses[0].Port)]);

        var failure = await Assert.ThrowsAsync<BlobNotFoundException>(
            () => BlobsProtocol.GetAsync(fetcher, address, Hash.Of("absent"u8), Ct));

        Assert.Equal(provider.EndpointId, failure.Provider);
    }
}

public class BlobTicketTests
{
    [Fact]
    public void RoundTrips()
    {
        var address = new EndpointAddr(
            SecretKey.Generate().PublicKey,
            [new IPEndPoint(IPAddress.Parse("192.0.2.1"), 4433)],
            new RelayUrl("https://relay.example.com"));

        var hash = Hash.Of("contents"u8);
        var text = new BlobTicket(address, hash).ToString();

        Assert.True(BlobTicket.TryParse(text, out var parsed));
        Assert.Equal(hash, parsed!.Hash);
        Assert.Equal(address, parsed.Address);
    }

    [Fact]
    public void AnEndpointTicketIsNotABlobTicket()
    {
        var endpointTicket = new EndpointTicket(new EndpointAddr(SecretKey.Generate().PublicKey)).ToString();

        Assert.False(BlobTicket.TryParse(endpointTicket, out _));
    }
}
