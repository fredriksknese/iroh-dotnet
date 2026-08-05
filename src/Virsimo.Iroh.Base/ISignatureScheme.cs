namespace Virsimo.Iroh.Base;

/// <summary>
/// The signature scheme used to authenticate endpoint identities.
/// </summary>
/// <remarks>
/// iroh hardcodes Ed25519 throughout, which upstream tracks as a problem
/// (n0-computer/iroh#3849 "Support non-Ed25519 endpoint IDs"). Every place in iroh-dotnet that
/// signs or verifies goes through this interface instead, so an additional scheme only has to be
/// implemented once. <see cref="EndpointId"/> is still fixed at 32 bytes; a scheme with a
/// differently sized public key would also need that representation widened.
/// </remarks>
public interface ISignatureScheme
{
    /// <summary>A stable name for the scheme, used in diagnostics and in wire negotiation.</summary>
    string Name { get; }

    /// <summary>Size in bytes of a public key.</summary>
    int PublicKeySize { get; }

    /// <summary>Size in bytes of a private key.</summary>
    int PrivateKeySize { get; }

    /// <summary>Size in bytes of a signature.</summary>
    int SignatureSize { get; }

    /// <summary>Fills <paramref name="destination"/> with a freshly generated private key.</summary>
    void GeneratePrivateKey(Span<byte> destination);

    /// <summary>Derives the public key for <paramref name="privateKey"/>.</summary>
    void DerivePublicKey(ReadOnlySpan<byte> privateKey, Span<byte> destination);

    /// <summary>Signs <paramref name="message"/>.</summary>
    void Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, Span<byte> signature);

    /// <summary>Verifies a signature, returning false for any malformed input.</summary>
    bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature);
}
