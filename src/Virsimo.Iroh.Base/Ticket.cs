using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Base;

/// <summary>
/// A ticket is a self-contained, copy-pasteable string that carries everything a peer needs to
/// reach something: a lowercase prefix naming the kind, then base32 of a postcard-encoded body.
/// </summary>
/// <remarks>
/// Versioning is each ticket's own business rather than the format's. Both tickets here follow
/// iroh's convention of wrapping the body in a single-variant enum, which costs one byte and
/// leaves room to add a second layout later without breaking readers of the first.
/// </remarks>
public abstract class Ticket
{
    /// <summary>The prefix identifying this kind of ticket, e.g. <c>endpoint</c>.</summary>
    public abstract string Kind { get; }

    /// <summary>Encodes the ticket body.</summary>
    public abstract byte[] EncodeBytes();

    /// <summary>Encodes the ticket into its canonical string form.</summary>
    public string EncodeString() => Kind + Base32.EncodeLower(EncodeBytes());

    /// <inheritdoc/>
    public override string ToString() => EncodeString();

    /// <summary>
    /// Splits a ticket string into its body bytes, verifying the prefix.
    /// </summary>
    /// <exception cref="FormatException">The prefix is wrong or the body is not base32.</exception>
    protected static byte[] DecodeString(string ticket, string expectedKind)
    {
        ArgumentException.ThrowIfNullOrEmpty(ticket);
        ArgumentException.ThrowIfNullOrEmpty(expectedKind);

        if (!ticket.StartsWith(expectedKind, StringComparison.Ordinal))
        {
            throw new FormatException($"Expected a ticket starting with '{expectedKind}'.");
        }

        if (!Base32.TryDecode(ticket.AsSpan(expectedKind.Length), out var decoded) || decoded.Length == 0)
        {
            throw new FormatException("Ticket body is not valid base32.");
        }

        return decoded;
    }
}

/// <summary>
/// A ticket carrying an <see cref="EndpointAddr"/> — the thing you hand someone so they can dial
/// you without any discovery service in the picture.
/// </summary>
public sealed class EndpointTicket : Ticket
{
    /// <summary>The prefix used by endpoint tickets.</summary>
    public const string TicketKind = "endpoint";

    /// <summary>Creates a ticket for <paramref name="address"/>.</summary>
    public EndpointTicket(EndpointAddr address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Address = address;
    }

    /// <summary>The address carried by the ticket.</summary>
    public EndpointAddr Address { get; }

    /// <inheritdoc/>
    public override string Kind => TicketKind;

    /// <inheritdoc/>
    public override byte[] EncodeBytes()
    {
        var writer = new PostcardWriter(64);
        writer.WriteVariant(0);
        Address.Write(writer);
        return writer.ToArray();
    }

    /// <summary>Parses an endpoint ticket.</summary>
    /// <exception cref="FormatException">The ticket is malformed.</exception>
    public static EndpointTicket Parse(string ticket)
    {
        var body = DecodeString(ticket, TicketKind);

        try
        {
            var reader = new PostcardReader(body);

            var variant = reader.ReadVariant();
            if (variant != 0)
            {
                throw new FormatException($"Unsupported endpoint ticket variant {variant}.");
            }

            var address = EndpointAddr.Read(ref reader);
            reader.EnsureFullyConsumed();
            return new EndpointTicket(address);
        }
        catch (Exception ex) when (ex is IrohProtocolException or ArgumentException)
        {
            throw new FormatException("Ticket body is malformed.", ex);
        }
    }

    /// <summary>Parses an endpoint ticket, returning false instead of throwing.</summary>
    public static bool TryParse(string? ticket, out EndpointTicket? endpointTicket)
    {
        endpointTicket = null;
        if (string.IsNullOrEmpty(ticket))
        {
            return false;
        }

        try
        {
            endpointTicket = Parse(ticket);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
