using Virsimo.Iroh.Base;
using Virsimo.Iroh.Blobs.Protocol;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

public class BlobsRequestTests
{
    private static readonly Hash SampleHash = Hash.Parse(
        "0000000000000000000000000000000000000000000000000000000000000000");

    [Fact]
    public void AWholeBlobIsTheShortestRequest()
    {
        // Worked through by hand from iroh-blobs' types: request type 0, the hash, then two range
        // entries — everything from chunk zero of the first blob, and nothing from the next blob
        // onwards, which is what stops the selection running on forever.
        var request = BlobsGetRequest.Blob(SampleHash);

        Assert.Equal(
            "00" +                          // Get
            new string('0', 64) +           // hash
            "02" +                          // two entries
            "00" + "01" + "00" +            // at blob 0: one boundary, at chunk 0
            "01" + "00",                    // one blob later: no boundaries, so nothing
            Convert.ToHexStringLower(request.Encode()));
    }

    [Fact]
    public void EverythingInASequenceIsOneEntry()
    {
        var request = BlobsGetRequest.All(SampleHash);

        Assert.Equal(
            "00" + new string('0', 64) + "01" + "00" + "01" + "00",
            Convert.ToHexStringLower(request.Encode()));
    }

    [Fact]
    public void BoundariesAreDeltaEncoded()
    {
        // Chunks 5..9 of a single blob: boundaries at 5 and 9, written as 5 then a gap of 4.
        var request = BlobsGetRequest.Range(SampleHash, ChunkRanges.Chunks(5, 9));

        Assert.Equal(
            "00" + new string('0', 64) +
            "02" +
            "00" + "02" + "05" + "04" +
            "01" + "00",
            Convert.ToHexStringLower(request.Encode()));
    }

    [Fact]
    public void RequestsRoundTrip()
    {
        var hash = Hash.Of("blob"u8);

        foreach (var request in new[]
        {
            BlobsGetRequest.Blob(hash),
            BlobsGetRequest.All(hash),
            BlobsGetRequest.Range(hash, ChunkRanges.Chunks(1, 4)),
            BlobsGetRequest.Range(hash, ChunkRanges.From(7)),
            BlobsGetRequest.Range(hash, ChunkRanges.LastChunk),
            new BlobsGetRequest(hash, ChunkRangesSeq.VerifiedSize),
            new BlobsGetRequest(hash, ChunkRangesSeq.FromRanges(
                [ChunkRanges.All, ChunkRanges.Empty, ChunkRanges.Chunks(2, 3)])),
        })
        {
            var decoded = BlobsGetRequest.Decode(request.Encode());

            Assert.Equal(request.Hash, decoded.Hash);
            Assert.Equal(request.Ranges, decoded.Ranges);
            Assert.Equal(request.Encode(), decoded.Encode());
        }
    }

    [Fact]
    public void ASelectionAppliesUntilTheNextEntry()
    {
        // The point of the offsets: one entry covers every blob after it, so a sequence of
        // thousands still describes "all of them" in a couple of bytes.
        Assert.True(ChunkRangesSeq.All[0].IsAll);
        Assert.True(ChunkRangesSeq.All[9999].IsAll);

        // A finite list, though, says nothing about what comes after it, which is what the closing
        // entry is for.
        var ranges = ChunkRangesSeq.FromRanges([ChunkRanges.All, ChunkRanges.Empty, ChunkRanges.All]);

        Assert.True(ranges[0].IsAll);
        Assert.True(ranges[1].IsEmpty);
        Assert.True(ranges[2].IsAll);
        Assert.True(ranges[3].IsEmpty);

        Assert.True(ChunkRangesSeq.Root[0].IsAll);
        Assert.True(ChunkRangesSeq.Root[1].IsEmpty);
        Assert.True(ChunkRangesSeq.Root[99].IsEmpty);
    }

    [Theory]
    // bao-tree's own worked examples for `truncate_ranges`, from the doc comment on it, for a blob
    // of seven chunks. Both sides of a transfer do this before walking the tree, so a disagreement
    // here is a disagreement about the byte stream.
    [InlineData("0,6", "0,6")]        // ends before the last chunk, so it is left alone
    [InlineData("0,7", "0")]          // ends at the end of the blob, so it becomes "everything"
    [InlineData("0,10,11,12", "0")]   // reaches past the end, so it becomes "everything"
    [InlineData("0,6,7,10", "0")]     // the hole before the last chunk is filled in
    [InlineData("3,6,7,10", "3")]     // and again, without the run having started at zero
    [InlineData("0,5,7,10", "0,5,7")] // chunk 5 stays out, but the tail opens up
    public void SelectionsPastTheEndOfABlobAskForItsLastChunk(string boundaries, string expected)
    {
        var ranges = ChunkRanges.FromBoundaries([.. boundaries.Split(',').Select(ulong.Parse)]);

        var truncated = ranges.TruncateTo(7 * 1024);

        Assert.Equal(expected, string.Join(",", truncated.Boundaries));
    }

    [Fact]
    public void AskingForTheLastChunkOfAnUnknownLengthLandsOnIt()
    {
        // How a size proof is asked for: a boundary no blob can reach, which truncation turns into
        // the last chunk of whatever length the provider turns out to have.
        var truncated = ChunkRanges.LastChunk.TruncateTo(100_000);

        Assert.Equal([ulong.MaxValue], truncated.Boundaries);
    }

    [Fact]
    public void ASubtreeCoveredInFullComesBackAsEverything()
    {
        // Renormalizing is what makes "chunks 16 onwards" and "everything" the same question once
        // the walk has descended into the subtree that starts at chunk 16 — and whether a subtree is
        // covered in full is what decides if its parent node goes on the wire.
        var (left, right) = ChunkRanges.Chunks(16, 32).TruncateTo(32 * 1024).SplitAt(0, 16);

        Assert.True(left.IsEmpty);
        Assert.True(right.IsAll);
    }

    [Fact]
    public void OnlyBlobsWithSomethingSelectedAreAnswered()
    {
        Assert.Equal([(0ul, ChunkRanges.All)], ChunkRangesSeq.Root.NonEmpty());

        // An open-ended sequence never stops on its own; the provider stops when the hashes run out.
        Assert.Equal(
            [(0ul, ChunkRanges.All), (1ul, ChunkRanges.All), (2ul, ChunkRanges.All)],
            ChunkRangesSeq.All.NonEmpty().Take(3));

        // Blob 1 is skipped rather than answered with nothing.
        var sparse = ChunkRangesSeq.FromRanges([ChunkRanges.All, ChunkRanges.Empty, ChunkRanges.Chunks(2, 3)]);

        Assert.Equal([(0ul, ChunkRanges.All), (2ul, ChunkRanges.Chunks(2, 3))], sparse.NonEmpty());
    }

    [Fact]
    public void MalformedRequestsAreRejected()
    {
        Assert.Throws<IrohProtocolException>(() => BlobsGetRequest.Decode([]));

        // A request type this build does not serve, rather than a corrupt one.
        Assert.Throws<IrohProtocolException>(() =>
            BlobsGetRequest.Decode([(byte)BlobsRequestType.Push, .. new byte[32]]));

        // Truncated before the ranges.
        Assert.Throws<IrohProtocolException>(() => BlobsGetRequest.Decode([0, .. new byte[16]]));

        // Trailing bytes after a complete request: the body runs to the end of the stream, so
        // anything left over means the two sides disagree about the format.
        Assert.Throws<IrohProtocolException>(() =>
            BlobsGetRequest.Decode([.. BlobsGetRequest.Blob(SampleHash).Encode(), 0]));

        // Boundaries that do not increase would describe an interval containing nothing.
        Assert.Throws<IrohProtocolException>(() =>
            BlobsGetRequest.Decode([0, .. new byte[32], 1, 0, 2, 5, 0]));
    }
}
