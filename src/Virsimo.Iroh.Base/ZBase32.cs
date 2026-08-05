namespace Virsimo.Iroh.Base;

/// <summary>
/// z-base-32 encoding, the human-oriented base32 alphabet iroh uses to render endpoint
/// identities and tickets.
/// </summary>
/// <remarks>
/// The alphabet is ordered so that characters which are easy to confuse are rare, and the
/// encoding is unpadded. See https://philzimmermann.com/docs/human-oriented-base-32-encoding.txt.
/// </remarks>
public static class ZBase32
{
    private const string Alphabet = "ybndrfg8ejkmcpqxot1uwisza345h769";

    private static readonly sbyte[] ReverseAlphabet = BuildReverseAlphabet();

    private static sbyte[] BuildReverseAlphabet()
    {
        var reverse = new sbyte[128];
        Array.Fill(reverse, (sbyte)-1);
        for (var i = 0; i < Alphabet.Length; i++)
        {
            reverse[Alphabet[i]] = (sbyte)i;
        }

        return reverse;
    }

    /// <summary>Encodes <paramref name="data"/> as an unpadded z-base-32 string.</summary>
    public static string Encode(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return string.Empty;
        }

        var charCount = (data.Length * 8 + 4) / 5;
        return string.Create(charCount, ToArrayIfNeeded(data), static (chars, source) =>
        {
            var bitBuffer = 0;
            var bitCount = 0;
            var index = 0;

            foreach (var b in source)
            {
                bitBuffer = (bitBuffer << 8) | b;
                bitCount += 8;

                while (bitCount >= 5)
                {
                    bitCount -= 5;
                    chars[index++] = Alphabet[(bitBuffer >> bitCount) & 0x1f];
                }
            }

            if (bitCount > 0)
            {
                // Pad the final group with zero bits rather than '=' characters.
                chars[index] = Alphabet[(bitBuffer << (5 - bitCount)) & 0x1f];
            }
        });
    }

    /// <summary>Decodes an unpadded z-base-32 string.</summary>
    /// <exception cref="FormatException">The input contains a character outside the alphabet.</exception>
    public static byte[] Decode(ReadOnlySpan<char> text)
    {
        if (!TryDecode(text, out var decoded))
        {
            throw new FormatException("Input is not valid z-base-32.");
        }

        return decoded;
    }

    /// <summary>Decodes an unpadded z-base-32 string, returning false instead of throwing.</summary>
    public static bool TryDecode(ReadOnlySpan<char> text, out byte[] decoded)
    {
        decoded = [];
        if (text.IsEmpty)
        {
            return true;
        }

        var byteCount = text.Length * 5 / 8;
        var result = new byte[byteCount];

        var bitBuffer = 0;
        var bitCount = 0;
        var index = 0;

        foreach (var c in text)
        {
            if (c >= ReverseAlphabet.Length)
            {
                return false;
            }

            var value = ReverseAlphabet[c];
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

        // Whatever bits are left over must be zero padding, otherwise the input carried
        // information we are about to silently discard.
        if (bitCount > 0 && (bitBuffer & ((1 << bitCount) - 1)) != 0)
        {
            return false;
        }

        decoded = result;
        return true;
    }

    private static byte[] ToArrayIfNeeded(ReadOnlySpan<byte> data) => data.ToArray();
}
