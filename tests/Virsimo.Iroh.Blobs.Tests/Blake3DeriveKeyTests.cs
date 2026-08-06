using Virsimo.Iroh.Base;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

public class Blake3DeriveKeyTests
{
    /// <summary>The context string the official test vectors derive with.</summary>
    private const string Context = "BLAKE3 2019-12-27 16:29:52 test vectors context";

    /// <summary>Input for the official BLAKE3 test vectors: bytes 0..250 repeating.</summary>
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
    // The derive_key outputs from the reference implementation's test_vectors.json, truncated to
    // the 32 bytes this returns. The lengths are the ones that exercise the block, chunk and tree
    // boundaries, since key derivation runs the same tree with a different starting state and it is
    // the boundaries that would expose getting that wrong.
    [InlineData(0, "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d")]
    [InlineData(1, "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c")]
    [InlineData(63, "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3")]
    [InlineData(64, "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e")]
    [InlineData(1023, "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea5")]
    [InlineData(1024, "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706")]
    [InlineData(1025, "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb")]
    [InlineData(2048, "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23")]
    [InlineData(3072, "050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b")]
    [InlineData(4096, "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9")]
    [InlineData(8192, "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d")]
    [InlineData(16384, "160e18b5878cd0df1c3af85eb25a0db5344d43a6fbd7a8ef4ed98d0714c3f7e1")]
    [InlineData(102400, "4652cff7a3f385a6103b5c260fc1593e13c778dbe608efb092fe7ee69df6e9c6")]
    public void MatchesTheOfficialVectors(int length, string expected)
    {
        var derived = Blake3.DeriveKey(Context, TestInput(length));

        Assert.Equal(expected, Convert.ToHexStringLower(derived));
    }

    [Fact]
    public void TheContextSeparatesTheOutput()
    {
        // The point of the mode: the same key material under a different context is unrelated.
        var material = TestInput(64);

        Assert.NotEqual(
            Convert.ToHexStringLower(Blake3.DeriveKey("one context", material)),
            Convert.ToHexStringLower(Blake3.DeriveKey("another context", material)));

        // And it is not simply hashing the concatenation, which would not separate anything.
        Assert.NotEqual(
            Convert.ToHexStringLower(Blake3.DeriveKey("ab", material)),
            Convert.ToHexStringLower(Blake3.Hash([.. "ab"u8, .. material])));
    }
}
