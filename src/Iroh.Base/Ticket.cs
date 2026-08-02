using Iroh.Base.Coding;

namespace Iroh.Base;

/// <summary>
/// A ticket is a self-contained, copy-pasteable string that carries everything a peer needs to
/// reach something: a prefix naming the kind, then z-base-32 of a versioned binary body.
/// </summary>
public abstract class Ticket
{
    /// <summary>Current ticket body version, bumped when a body layout changes.</summary>
    protected const byte CurrentVersion = 1;

    /// <summary>The prefix identifying this kind of ticket, e.g. <c>endpoint</c>.</summary>
    public abstract string Prefix { get; }

    /// <summary>Writes the ticket body, excluding the version byte.</summary>
    protected abstract void WriteBody(BufferWriter writer);

    /// <inheritdoc/>
    public override string ToString()
    {
        var writer = new BufferWriter();
        writer.WriteByte(CurrentVersion);
        WriteBody(writer);
        return Prefix + ZBase32.Encode(writer.WrittenSpan);
    }

    /// <summary>
    /// Splits a ticket string into its body bytes, verifying the prefix and version.
    /// </summary>
    protected static byte[] DecodeBody(string ticket, string expectedPrefix)
    {
        ArgumentException.ThrowIfNullOrEmpty(ticket);
        ArgumentException.ThrowIfNullOrEmpty(expectedPrefix);

        if (!ticket.StartsWith(expectedPrefix, StringComparison.Ordinal))
        {
            throw new FormatException($"Expected a ticket starting with '{expectedPrefix}'.");
        }

        if (!ZBase32.TryDecode(ticket.AsSpan(expectedPrefix.Length), out var decoded) || decoded.Length == 0)
        {
            throw new FormatException("Ticket body is not valid z-base-32.");
        }

        if (decoded[0] != CurrentVersion)
        {
            throw new FormatException(
                $"Unsupported ticket version {decoded[0]}; this build understands version {CurrentVersion}.");
        }

        return decoded[1..];
    }
}

/// <summary>
/// A ticket carrying an <see cref="EndpointAddr"/> — the thing you hand someone so they can dial
/// you without any discovery service in the picture.
/// </summary>
public sealed class EndpointTicket : Ticket
{
    /// <summary>The prefix used by endpoint tickets.</summary>
    public const string TicketPrefix = "endpoint";

    /// <summary>Creates a ticket for <paramref name="address"/>.</summary>
    public EndpointTicket(EndpointAddr address)
    {
        ArgumentNullException.ThrowIfNull(address);
        Address = address;
    }

    /// <summary>The address carried by the ticket.</summary>
    public EndpointAddr Address { get; }

    /// <inheritdoc/>
    public override string Prefix => TicketPrefix;

    /// <inheritdoc/>
    protected override void WriteBody(BufferWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        writer.WriteEndpointId(Address.EndpointId);
        writer.WriteVarInt((ulong)Address.DirectAddresses.Length);
        foreach (var direct in Address.DirectAddresses)
        {
            writer.WriteIPEndPoint(direct);
        }

        writer.WriteString(Address.RelayUrl?.ToString() ?? string.Empty);
    }

    /// <summary>Parses an endpoint ticket.</summary>
    /// <exception cref="FormatException">The ticket is malformed.</exception>
    public static EndpointTicket Parse(string ticket)
    {
        var body = DecodeBody(ticket, TicketPrefix);

        try
        {
            var reader = new BufferReader(body);
            var endpointId = reader.ReadEndpointId();

            var count = reader.ReadVarInt();
            var addresses = new List<System.Net.IPEndPoint>((int)Math.Min(count, 64));
            for (ulong i = 0; i < count; i++)
            {
                addresses.Add(reader.ReadIPEndPoint());
            }

            var relayText = reader.ReadString();
            RelayUrl? relayUrl = null;
            if (relayText.Length > 0 && !RelayUrl.TryParse(relayText, out relayUrl))
            {
                throw new FormatException($"Ticket carries an invalid relay url '{relayText}'.");
            }

            return new EndpointTicket(new EndpointAddr(endpointId, addresses, relayUrl));
        }
        catch (IrohProtocolException ex)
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
