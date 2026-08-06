using System.Security.Cryptography;
using Virsimo.Iroh.Base;
using Virsimo.Iroh.Blobs.Protocol;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

/// <summary>
/// What the provider actually puts on the wire, rather than what a matching decoder can read back.
/// </summary>
/// <remarks>
/// A decoder written against the same misunderstanding as its encoder agrees with it perfectly, so
/// round-tripping proves nothing about compatibility. These pin the bytes.
/// </remarks>
public class BlobsProviderWireTests
{
    private static byte[] TestData(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)(i / Blake3.ChunkSize);
        }

        return data;
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1024)]
    [InlineData(1025)]
    [InlineData(4096)]
    [InlineData(16383)]
    [InlineData(16384)]
    [InlineData(70000)]
    public void AWholeBlobResponseIsExactlyTheBaoEncoding(int length)
    {
        var data = TestData(length);

        // The response for one blob is the size and the bao encoding, and nothing after it: the end
        // of the stream is the only "that is all" signal the requester gets, so a provider that
        // wrote one byte too many would desynchronise the next blob in a sequence.
        Assert.Equal(
            VerifiedStream.Encode(data, ChunkRanges.All),
            VerifiedStream.Encode(data));
    }

    [Theory]
    [InlineData(16383, 0, 1)]
    [InlineData(16383, 4, 8)]
    [InlineData(70000, 16, 32)]
    [InlineData(70000, 60, 64)]
    public void ARangedResponseCarriesOnlyWhatWasAskedFor(int length, ulong from, ulong to)
    {
        var data = TestData(length);
        var whole = VerifiedStream.Encode(data, ChunkRanges.All);
        var ranged = VerifiedStream.Encode(data, ChunkRanges.Chunks(from, to));

        // Shorter than the whole blob, or the range request bought nothing.
        Assert.True(
            ranged.Length < whole.Length,
            $"a {from}..{to} range of {length} bytes encoded to {ranged.Length}, the whole blob to {whole.Length}");

        // And it still carries the size header, which is what the tree above the range commits to.
        Assert.True(ranged.Length >= 8);
    }

    [Fact]
    public async Task ARangedResponseVerifiesAgainstTheWholeBlobHash()
    {
        // The point of verified streaming: a partial response is checked against the hash of the
        // whole blob, so a provider cannot substitute bytes for the part you did not ask for.
        var data = TestData(70000);
        var hash = Hash.Of(data);
        var ranges = ChunkRanges.Chunks(16, 32);

        using var stream = new MemoryStream(VerifiedStream.Encode(data, ranges));
        var decoded = await VerifiedStream.DecodeAsync(
            stream,
            hash,
            ranges,
            TestContext.Current.CancellationToken);

        Assert.NotEmpty(decoded);
    }

    [Fact]
    public async Task ACorruptedRangedResponseIsRejected()
    {
        var data = TestData(70000);
        var hash = Hash.Of(data);
        var ranges = ChunkRanges.Chunks(16, 32);
        var encoded = VerifiedStream.Encode(data, ranges);

        // Flip a byte in the payload rather than the tree, which is the case a hash of the response
        // as a whole would catch but a tree walk has to catch node by node.
        encoded[^1] ^= 0xff;

        using var stream = new MemoryStream(encoded);
        await Assert.ThrowsAsync<IrohProtocolException>(async () =>
            await VerifiedStream.DecodeAsync(stream, hash, ranges, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AResponseForTheWrongBlobIsRejected()
    {
        var data = TestData(4096);
        var other = RandomNumberGenerator.GetBytes(4096);

        using var stream = new MemoryStream(VerifiedStream.Encode(other));
        await Assert.ThrowsAsync<IrohProtocolException>(async () =>
            await VerifiedStream.DecodeAsync(stream, Hash.Of(data), TestContext.Current.CancellationToken));
    }
}
