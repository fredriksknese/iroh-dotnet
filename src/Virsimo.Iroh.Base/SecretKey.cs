using System.Security.Cryptography;

namespace Virsimo.Iroh.Base;

/// <summary>
/// The private key backing an <see cref="EndpointId"/>.
/// </summary>
/// <remarks>
/// Generate one per endpoint and persist it if you want a stable identity across restarts;
/// iroh generates a fresh identity on every start unless told otherwise.
/// </remarks>
public sealed class SecretKey
{
    private readonly byte[] _privateKey;

    private SecretKey(byte[] privateKey, ISignatureScheme scheme)
    {
        _privateKey = privateKey;
        Scheme = scheme;

        var publicKey = new byte[scheme.PublicKeySize];
        scheme.DerivePublicKey(_privateKey, publicKey);
        PublicKey = new EndpointId(publicKey);
    }

    /// <summary>The signature scheme this key belongs to.</summary>
    public ISignatureScheme Scheme { get; }

    /// <summary>The public half of this key: the endpoint's identity.</summary>
    public EndpointId PublicKey { get; }

    /// <summary>Generates a new random key.</summary>
    public static SecretKey Generate(ISignatureScheme? scheme = null)
    {
        scheme ??= Ed25519SignatureScheme.Instance;
        var privateKey = new byte[scheme.PrivateKeySize];
        scheme.GeneratePrivateKey(privateKey);
        return new SecretKey(privateKey, scheme);
    }

    /// <summary>Loads a key from its raw bytes.</summary>
    public static SecretKey FromBytes(ReadOnlySpan<byte> privateKey, ISignatureScheme? scheme = null)
    {
        scheme ??= Ed25519SignatureScheme.Instance;
        if (privateKey.Length != scheme.PrivateKeySize)
        {
            throw new ArgumentException(
                $"A {scheme.Name} private key is {scheme.PrivateKeySize} bytes, got {privateKey.Length}.",
                nameof(privateKey));
        }

        return new SecretKey(privateKey.ToArray(), scheme);
    }

    /// <summary>Loads a key from the z-base-32 form produced by <see cref="ToBase32"/>.</summary>
    public static SecretKey Parse(ReadOnlySpan<char> text, ISignatureScheme? scheme = null) =>
        FromBytes(ZBase32.Decode(text), scheme);

    /// <summary>
    /// Reads a key from <paramref name="path"/>, generating and saving a new one if the file does
    /// not exist. This is the usual way to give a long-running endpoint a stable identity.
    /// </summary>
    public static async Task<SecretKey> LoadOrCreateAsync(
        string path,
        ISignatureScheme? scheme = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);

        if (File.Exists(path))
        {
            var text = (await File.ReadAllTextAsync(path, cancellationToken).ConfigureAwait(false)).Trim();
            return Parse(text, scheme);
        }

        var key = Generate(scheme);
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        await File.WriteAllTextAsync(path, key.ToBase32(), cancellationToken).ConfigureAwait(false);
        return key;
    }

    /// <summary>Copies the raw private key. Handle the result carefully.</summary>
    public byte[] ToBytes() => _privateKey.AsSpan().ToArray();

    /// <summary>Renders the private key as z-base-32, for persistence.</summary>
    public string ToBase32() => ZBase32.Encode(_privateKey);

    /// <summary>Signs <paramref name="message"/> with this key.</summary>
    public byte[] Sign(ReadOnlySpan<byte> message)
    {
        var signature = new byte[Scheme.SignatureSize];
        Scheme.Sign(_privateKey, message, signature);
        return signature;
    }

    /// <summary>Signs <paramref name="message"/> into <paramref name="signature"/>.</summary>
    public void Sign(ReadOnlySpan<byte> message, Span<byte> signature) =>
        Scheme.Sign(_privateKey, message, signature);

    /// <summary>
    /// Renders the endpoint identity only. The private half is deliberately never included, so a
    /// key cannot leak into a log line by accident — use <see cref="ToBase32"/> when you mean to
    /// serialize it.
    /// </summary>
    public override string ToString() => $"SecretKey({PublicKey})";

    /// <summary>Clears the in-memory copy of the private key.</summary>
    public void Clear() => CryptographicOperations.ZeroMemory(_privateKey);
}
