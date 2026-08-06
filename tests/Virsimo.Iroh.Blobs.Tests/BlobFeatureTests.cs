using System.Net;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Net;
using Virsimo.Iroh.Net.Protocol;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

public class ChunkRangeTests
{
    [Fact]
    public void CoversTheChunksAByteRangeTouches()
    {
        Assert.Equal(new ChunkRange(0, 1), ChunkRange.ForBytes(0, 100));
        Assert.Equal(new ChunkRange(0, 2), ChunkRange.ForBytes(0, 1025));
        Assert.Equal(new ChunkRange(1, 3), ChunkRange.ForBytes(1024, 1025));
    }

    [Fact]
    public void SplitsWithoutGapsOrOverlaps()
    {
        var slices = ChunkRange.All.Split(4, totalChunks: 10);

        Assert.Equal(4, slices.Count);
        Assert.Equal(0ul, slices[0].Start);
        Assert.Equal(10ul, slices[^1].End);

        for (var i = 1; i < slices.Count; i++)
        {
            Assert.Equal(slices[i - 1].End, slices[i].Start);
        }
    }

    [Fact]
    public void NeverSplitsIntoMorePartsThanChunks()
    {
        Assert.Single(ChunkRange.All.Split(8, totalChunks: 1));
    }
}

public class RangeRequestTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static byte[] Data(int length)
    {
        var data = new byte[length];
        Random.Shared.NextBytes(data);
        return data;
    }

    [Fact]
    public async Task APartialStreamVerifiesAgainstTheWholeBlobHash()
    {
        // The point of ranged fetches: you get part of a blob but still prove it belongs to the
        // hash you asked for.
        var data = Data(16_384);
        var hash = Hash.Of(data);
        var range = new ChunkRange(4, 8);

        using var encoded = new MemoryStream(VerifiedStream.EncodeRange(data, range));
        var result = await VerifiedStream.DecodeRangeAsync(encoded, hash, range, Ct);

        Assert.Equal(data.Length, result.Length);
        Assert.Equal(
            data.AsSpan(4 * Blake3.ChunkSize, 4 * Blake3.ChunkSize).ToArray(),
            result.Data.AsSpan(4 * Blake3.ChunkSize, 4 * Blake3.ChunkSize).ToArray());

        // And nothing outside it arrived, even though the chunk group holding those four chunks is
        // sixteen chunks wide: a partial request is answered at chunk granularity, not group
        // granularity, or a one-kilobyte read would cost sixteen.
        Assert.All(result.Data[..(4 * Blake3.ChunkSize)], b => Assert.Equal(0, b));
        Assert.All(result.Data[(8 * Blake3.ChunkSize)..], b => Assert.Equal(0, b));
    }

    [Fact]
    public async Task APartialStreamIsSmallerThanTheWholeBlob()
    {
        var data = Data(64 * 1024);
        var whole = VerifiedStream.Encode(data);
        var part = VerifiedStream.EncodeRange(data, new ChunkRange(0, 2));

        Assert.True(part.Length < whole.Length / 4, $"partial encoding was {part.Length} of {whole.Length} bytes");
        await Task.CompletedTask;
    }

    [Fact]
    public async Task ATamperedPartialStreamIsRejected()
    {
        var data = Data(16_384);
        var hash = Hash.Of(data);
        var range = new ChunkRange(4, 8);

        var encoded = VerifiedStream.EncodeRange(data, range);
        encoded[^1] ^= 0xff;

        using var stream = new MemoryStream(encoded);
        await Assert.ThrowsAsync<IrohProtocolException>(
            () => VerifiedStream.DecodeRangeAsync(stream, hash, range, Ct));
    }

    [Fact]
    public async Task EveryRangeOfEveryShapeRoundTrips()
    {
        foreach (var length in new[] { 1024, 2048, 5000, 20_000 })
        {
            var data = Data(length);
            var hash = Hash.Of(data);
            var chunks = (ulong)((length + Blake3.ChunkSize - 1) / Blake3.ChunkSize);

            for (ulong start = 0; start < chunks; start++)
            {
                var range = new ChunkRange(start, start + 1);
                using var encoded = new MemoryStream(VerifiedStream.EncodeRange(data, range));
                var result = await VerifiedStream.DecodeRangeAsync(encoded, hash, range, Ct);

                var from = (int)(start * Blake3.ChunkSize);
                var count = Math.Min(Blake3.ChunkSize, length - from);

                Assert.Equal(
                    data.AsSpan(from, count).ToArray(),
                    result.Data.AsSpan(from, count).ToArray());
            }
        }
    }
}

public class FileSystemBlobStoreTests
{
    private static string TempDirectory() =>
        Path.Combine(Path.GetTempPath(), $"iroh-dotnet-blobs-{Guid.NewGuid():N}");

    [Fact]
    public void StoresAndRetrievesBlobs()
    {
        var directory = TempDirectory();
        try
        {
            var store = new FileSystemBlobStore(directory);
            var payload = "on disk"u8.ToArray();

            var hash = store.Add(payload);

            Assert.True(store.Contains(hash));
            Assert.True(store.TryGet(hash, out var loaded));
            Assert.Equal(payload, loaded.ToArray());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void BlobsSurviveReopeningTheStore()
    {
        // The whole reason for a filesystem store: content outlives the process.
        var directory = TempDirectory();
        try
        {
            var hash = new FileSystemBlobStore(directory).Add("persisted"u8);

            var reopened = new FileSystemBlobStore(directory);

            Assert.Equal(1, reopened.Count);
            Assert.True(reopened.Contains(hash));
            Assert.Contains(hash, reopened.Hashes);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void AddingTheSameBlobTwiceIsIdempotent()
    {
        var directory = TempDirectory();
        try
        {
            var store = new FileSystemBlobStore(directory);

            var first = store.Add("same"u8);
            var second = store.Add("same"u8);

            Assert.Equal(first, second);
            Assert.Equal(1, store.Count);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}

public class HashSeqTests
{
    [Fact]
    public void RoundTrips()
    {
        var hashes = new[] { Hash.Of("a"u8), Hash.Of("b"u8), Hash.Of("c"u8) };
        var sequence = new HashSeq(hashes);

        var decoded = HashSeq.Decode(sequence.Encode());

        Assert.Equal(3, decoded.Count);
        Assert.Equal(hashes, decoded.Hashes);
    }

    [Fact]
    public void RejectsAMisalignedLength()
    {
        Assert.Throws<IrohProtocolException>(() => HashSeq.Decode(new byte[33]));
        Assert.False(HashSeq.TryDecode(new byte[31], out _));
    }

    [Fact]
    public void StoringACollectionStoresEveryMember()
    {
        var store = new MemoryBlobStore();
        ReadOnlyMemory<byte>[] blobs = ["one"u8.ToArray(), "two"u8.ToArray()];

        var sequenceHash = HashSeq.Store(store, blobs);

        Assert.True(store.TryGet(sequenceHash, out var raw));
        var sequence = HashSeq.Decode(raw.Span);

        Assert.Equal(2, sequence.Count);
        Assert.All(sequence.Hashes, hash => Assert.True(store.Contains(hash)));
    }
}

public class BlobDownloaderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<(Endpoint Endpoint, Router Router)> StartProviderAsync(IBlobStore store)
    {
        var options = new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) };
        options.Alpns.Add(BlobsProtocol.Alpn);

        var endpoint = await Endpoint.BindAsync(options, TestContext.Current.CancellationToken);
        var router = Router.Create(endpoint).Accept(BlobsProtocol.Alpn, new BlobsProtocol(store)).Spawn();

        return (endpoint, router);
    }

    private static EndpointAddr AddressOf(Endpoint endpoint) =>
        new(endpoint.EndpointId, [new IPEndPoint(IPAddress.Loopback, endpoint.Address.DirectAddresses[0].Port)]);

    [Fact]
    public async Task SplitsOneBlobAcrossSeveralProviders()
    {
        var payload = new byte[200_000];
        Random.Shared.NextBytes(payload);

        var storeA = new MemoryBlobStore();
        var storeB = new MemoryBlobStore();
        var hash = storeA.Add(payload);
        storeB.Add(payload);

        var (providerA, routerA) = await StartProviderAsync(storeA);
        var (providerB, routerB) = await StartProviderAsync(storeB);
        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        try
        {
            var downloader = new BlobDownloader(fetcher);
            var fetched = await downloader.DownloadAsync(
                hash,
                [AddressOf(providerA), AddressOf(providerB)],
                Ct);

            Assert.Equal(payload, fetched);
        }
        finally
        {
            await routerA.DisposeAsync();
            await routerB.DisposeAsync();
            await providerA.DisposeAsync();
            await providerB.DisposeAsync();
        }
    }

    [Fact]
    public async Task FailsOverWhenAProviderIsUnreachable()
    {
        var payload = new byte[4096];
        Random.Shared.NextBytes(payload);

        var store = new MemoryBlobStore();
        var hash = store.Add(payload);

        var (provider, router) = await StartProviderAsync(store);
        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions
            {
                BindAddresses = { new IPEndPoint(IPAddress.Loopback, 0) },
                ConnectTimeout = TimeSpan.FromSeconds(3),
            },
            Ct);

        try
        {
            // A provider that is not listening at all, ahead of the one that works.
            var dead = new EndpointAddr(
                SecretKey.Generate().PublicKey,
                [new IPEndPoint(IPAddress.Loopback, 1)]);

            var downloader = new BlobDownloader(fetcher);
            var fetched = await downloader.DownloadAsync(hash, [dead, AddressOf(provider)], Ct);

            Assert.Equal(payload, fetched);
        }
        finally
        {
            await router.DisposeAsync();
            await provider.DisposeAsync();
        }
    }

    [Fact]
    public async Task DownloadsAWholeCollection()
    {
        var store = new MemoryBlobStore();
        ReadOnlyMemory<byte>[] members = ["first file"u8.ToArray(), "second file"u8.ToArray()];
        var sequenceHash = HashSeq.Store(store, members);

        var (provider, router) = await StartProviderAsync(store);
        await using var fetcher = await Endpoint.BindAsync(
            new EndpointOptions { BindAddress = new IPEndPoint(IPAddress.Loopback, 0) },
            Ct);

        try
        {
            var downloader = new BlobDownloader(fetcher);
            var blobs = await downloader.DownloadCollectionAsync(sequenceHash, [AddressOf(provider)], Ct);

            Assert.Equal(2, blobs.Count);
            Assert.Equal(members[0].ToArray(), blobs[0]);
            Assert.Equal(members[1].ToArray(), blobs[1]);
        }
        finally
        {
            await router.DisposeAsync();
            await provider.DisposeAsync();
        }
    }
}
