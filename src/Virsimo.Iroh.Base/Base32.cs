namespace Virsimo.Iroh.Base;

/// <summary>
/// Unpadded RFC 4648 base32, the encoding iroh uses for ticket strings and as the alternative
/// text form of an endpoint identity.
/// </summary>
/// <remarks>
/// iroh writes tickets with the standard <c>A–Z2–7</c> alphabet and then lowercases the whole
/// string, and accepts either case when reading one back. This is a different alphabet from
/// <see cref="ZBase32"/>, which iroh reserves for pkarr domain names, and from
/// <see cref="Base32Dnssec"/>, which it uses for TLS server names.
/// </remarks>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private static readonly Base32Codec Codec = new(Alphabet);

    /// <summary>Encodes <paramref name="data"/> as unpadded lowercase base32.</summary>
    public static string EncodeLower(ReadOnlySpan<byte> data) => Codec.Encode(data, lowercase: true);

    /// <summary>Encodes <paramref name="data"/> as unpadded uppercase base32.</summary>
    public static string Encode(ReadOnlySpan<byte> data) => Codec.Encode(data, lowercase: false);

    /// <summary>Decodes unpadded base32 in either case.</summary>
    /// <exception cref="FormatException">The input is not valid base32.</exception>
    public static byte[] Decode(ReadOnlySpan<char> text) =>
        TryDecode(text, out var decoded) ? decoded : throw new FormatException("Input is not valid base32.");

    /// <summary>Decodes unpadded base32 in either case, returning false instead of throwing.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] decoded) => Codec.TryDecode(text, out decoded);
}

/// <summary>
/// Unpadded base32hex with the DNSSEC alphabet, which iroh uses to turn an endpoint identity into
/// a TLS server name.
/// </summary>
/// <remarks>
/// The alphabet is ordered so that encoded strings sort the same way the bytes behind them do, and
/// it is what <c>data_encoding::BASE32_DNSSEC</c> produces. Hex would need 64 characters for an
/// endpoint id, one more than a DNS label allows, which is why this exists at all.
/// </remarks>
public static class Base32Dnssec
{
    private const string Alphabet = "0123456789abcdefghijklmnopqrstuv";

    private static readonly Base32Codec Codec = new(Alphabet);

    /// <summary>Encodes <paramref name="data"/>.</summary>
    public static string Encode(ReadOnlySpan<byte> data) => Codec.Encode(data, lowercase: true);

    /// <summary>Decodes, returning false instead of throwing.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] decoded) => Codec.TryDecode(text, out decoded);
}

/// <summary>The bit-shuffling shared by every base32 alphabet here.</summary>
internal sealed class Base32Codec
{
    private readonly string _alphabet;
    private readonly sbyte[] _reverse;

    public Base32Codec(string alphabet)
    {
        _alphabet = alphabet;
        _reverse = new sbyte[128];
        Array.Fill(_reverse, (sbyte)-1);

        for (var i = 0; i < alphabet.Length; i++)
        {
            var c = alphabet[i];
            _reverse[char.ToUpperInvariant(c)] = (sbyte)i;
            _reverse[char.ToLowerInvariant(c)] = (sbyte)i;
        }
    }

    public string Encode(ReadOnlySpan<byte> data, bool lowercase)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var charCount = (data.Length * 8 + 4) / 5;
        return string.Create(charCount, (Codec: this, Source: data.ToArray(), Lowercase: lowercase), static (chars, state) =>
        {
            var alphabet = state.Codec._alphabet;
            var bitBuffer = 0;
            var bitCount = 0;
            var index = 0;

            foreach (var b in state.Source)
            {
                bitBuffer = (bitBuffer << 8) | b;
                bitCount += 8;

                while (bitCount >= 5)
                {
                    bitCount -= 5;
                    chars[index++] = alphabet[(bitBuffer >> bitCount) & 0x1f];
                }
            }

            if (bitCount > 0)
            {
                chars[index] = alphabet[(bitBuffer << (5 - bitCount)) & 0x1f];
            }

            if (state.Lowercase)
            {
                for (var i = 0; i < chars.Length; i++)
                {
                    chars[i] = char.ToLowerInvariant(chars[i]);
                }
            }
        });
    }

    public bool TryDecode(ReadOnlySpan<char> text, out byte[] decoded)
    {
        decoded = [];
        if (text.IsEmpty)
        {
            return true;
        }

        // Only some lengths can come from a whole number of input bytes; the rest carry a partial
        // group that no encoder would have produced.
        if ((text.Length % 8) is 1 or 3 or 6)
        {
            return false;
        }

        var result = new byte[text.Length * 5 / 8];

        var bitBuffer = 0;
        var bitCount = 0;
        var index = 0;

        foreach (var c in text)
        {
            if (c >= _reverse.Length)
            {
                return false;
            }

            var value = _reverse[c];
            if (value < 0)
            {
                return false;
            }

            bitBuffer = (bitBuffer << 5) | (byte)value;
            bitCount += 5;

            if (bitCount >= 8)
            {
                bitCount -= 8;
                result[index++] = (byte)((bitBuffer >> bitCount) & 0xff);
            }
        }

        // Leftover bits must be zero padding, otherwise the input carried information that
        // decoding is about to silently discard.
        if (bitCount > 0 && (bitBuffer & ((1 << bitCount) - 1)) != 0)
        {
            return false;
        }

        decoded = result;
        return true;
    }
}
