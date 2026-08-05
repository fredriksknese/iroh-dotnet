using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Virsimo.Iroh.Base;

/// <summary>
/// The default <see cref="ISignatureScheme"/>: Ed25519, matching iroh's endpoint identities.
/// </summary>
/// <remarks>
/// .NET 10 has no in-box Ed25519 implementation — the <c>Ed25519</c> names in
/// <c>System.Security.Cryptography</c> belong to composite ML-DSA algorithm identifiers — so this
/// uses the pure-managed BouncyCastle implementation.
/// </remarks>
public sealed class Ed25519SignatureScheme : ISignatureScheme
{
    /// <summary>The shared instance.</summary>
    public static Ed25519SignatureScheme Instance { get; } = new();

    private Ed25519SignatureScheme()
    {
    }

    /// <inheritdoc/>
    public string Name => "ed25519";

    /// <inheritdoc/>
    public int PublicKeySize => Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.PublicKeySize;

    /// <inheritdoc/>
    public int PrivateKeySize => Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.SecretKeySize;

    /// <inheritdoc/>
    public int SignatureSize => Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.SignatureSize;

    /// <inheritdoc/>
    public void GeneratePrivateKey(Span<byte> destination)
    {
        ThrowIfWrongSize(destination.Length, PrivateKeySize, nameof(destination));
        RandomNumberGenerator.Fill(destination);
    }

    /// <inheritdoc/>
    public void DerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination)
    {
        ThrowIfWrongSize(privateKey.Length, PrivateKeySize, nameof(privateKey));
        ThrowIfWrongSize(destination.Length, PublicKeySize, nameof(destination));

        var parameters = new Ed25519PrivateKeyParameters(privateKey);
        parameters.GeneratePublicKey().Encode(destination);
    }

    /// <inheritdoc/>
    public void Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, Span<byte> signature)
    {
        ThrowIfWrongSize(privateKey.Length, PrivateKeySize, nameof(privateKey));
        ThrowIfWrongSize(signature.Length, SignatureSize, nameof(signature));

        var signer = new Ed25519Signer();
        signer.Init(forSigning: true, new Ed25519PrivateKeyParameters(privateKey));
        signer.BlockUpdate(message);
        signer.GenerateSignature().CopyTo(signature);
    }

    /// <inheritdoc/>
    public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
        {
            return false;
        }

        try
        {
            var signer = new Ed25519Signer();
            signer.Init(forSigning: false, new Ed25519PublicKeyParameters(publicKey));
            signer.BlockUpdate(message);
            return signer.VerifySignature(signature.ToArray());
        }
        catch (ArgumentException)
        {
            // A public key that is not a valid curve point is a bad signature, not a crash.
            return false;
        }
    }

    private static void ThrowIfWrongSize(int actual, int expected, string paramName)
    {
        if (actual != expected)
        {
            throw new ArgumentException($"Expected {expected} bytes, got {actual}.", paramName);
        }
    }
}
