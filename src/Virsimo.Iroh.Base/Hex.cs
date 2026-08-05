namespace Virsimo.Iroh.Base;

/// <summary>
/// Lowercase hex, the form iroh renders endpoint identities and blob hashes in.
/// </summary>
public static class Hex
{
    /// <summary>Encodes <paramref name="data"/> as lowercase hex.</summary>
    public static string Encode(ReadOnlySpan<byte> data) => Convert.ToHexStringLower(data);

    /// <summary>
    /// Decodes hex of either case into <paramref name="destination"/>, returning false rather than
    /// throwing on anything malformed.
    /// </summary>
    public static bool TryDecode(ReadOnlySpan<char> text, Span<byte> destination)
    {
        if (text.Length != destination.Length * 2)
        {
            return false;
        }

        for (var i = 0; i < destination.Length; i++)
        {
            var high = DecodeNibble(text[i * 2]);
            var low = DecodeNibble(text[(i * 2) + 1]);
            if (high < 0 || low < 0)
            {
                return false;
            }

            destination[i] = (byte)((high << 4) | low);
        }

        return true;
    }

    private static int DecodeNibble(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };
}
