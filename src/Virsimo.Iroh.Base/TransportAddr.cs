using System.Net;
using System.Net.Sockets;
using Virsimo.Iroh.Base.Coding;

namespace Virsimo.Iroh.Base;

/// <summary>
/// One way of reaching an endpoint: through a relay, at an IP address, or over a transport this
/// build knows nothing about.
/// </summary>
/// <remarks>
/// <para>
/// This mirrors iroh's <c>TransportAddr</c>. The three cases are an enum on the wire, written as a
/// postcard variant index followed by that variant's payload, so the numbering here is part of the
/// format and cannot be reordered.
/// </para>
/// <para>
/// Ordering matters just as much: iroh keeps these in a <c>BTreeSet</c>, so the order defined by
/// <see cref="CompareTo"/> decides the byte order of every encoded address, and a ticket that
/// sorts differently is a ticket with different bytes.
/// </para>
/// </remarks>
public abstract class TransportAddr : IEquatable<TransportAddr>, IComparable<TransportAddr>
{
    private TransportAddr()
    {
    }

    /// <summary>The postcard variant index of this case.</summary>
    public abstract uint Variant { get; }

    /// <summary>Creates a relay address.</summary>
    public static TransportAddr FromRelay(RelayUrl url) => new Relay(url);

    /// <summary>Creates an IP address.</summary>
    public static TransportAddr FromIp(IPEndPoint endPoint) => new Ip(endPoint);

    /// <summary>Creates an address for a transport this build does not implement.</summary>
    public static TransportAddr FromCustom(ulong transportId, ReadOnlySpan<byte> data) =>
        new Custom(transportId, data.ToArray());

    /// <summary>Writes this address in postcard form.</summary>
    public void Write(PostcardWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);

        writer.WriteVariant(Variant);
        WritePayload(writer);
    }

    /// <summary>Reads an address in postcard form.</summary>
    /// <exception cref="IrohProtocolException">The address is malformed or of an unknown kind.</exception>
    public static TransportAddr Read(ref PostcardReader reader)
    {
        var variant = reader.ReadVariant();
        switch (variant)
        {
            case 0:
            {
                var text = reader.ReadString();
                if (!RelayUrl.TryParse(text, out var url))
                {
                    throw new IrohProtocolException($"'{text}' is not a valid relay url.");
                }

                return new Relay(url!);
            }

            case 1:
                return new Ip(reader.ReadSocketAddress());

            case 2:
            {
                var id = reader.ReadVarUInt();
                return new Custom(id, ReadCustomData(ref reader));
            }

            default:
                // An address kind added after this build was written. There is no length prefix to
                // skip it with, so the whole message has to be given up on.
                throw new IrohProtocolException($"Unknown transport address kind {variant}.");
        }
    }

    /// <inheritdoc/>
    public abstract bool Equals(TransportAddr? other);

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as TransportAddr);

    /// <inheritdoc/>
    public abstract override int GetHashCode();

    /// <summary>Orders addresses the way iroh's <c>BTreeSet</c> does: by kind, then by payload.</summary>
    public int CompareTo(TransportAddr? other)
    {
        if (other is null)
        {
            return 1;
        }

        var byVariant = Variant.CompareTo(other.Variant);
        return byVariant != 0 ? byVariant : ComparePayload(other);
    }

    /// <summary>Writes the payload that follows the variant index.</summary>
    protected abstract void WritePayload(PostcardWriter writer);

    /// <summary>Compares against another address of the same kind.</summary>
    protected abstract int ComparePayload(TransportAddr other);

    private static byte[] ReadCustomData(ref PostcardReader reader)
    {
        // iroh's `CustomAddrBytes` is itself an enum, so a short address is on the wire as a
        // length byte followed by a full thirty bytes of storage, most of it padding.
        var representation = reader.ReadVariant();
        switch (representation)
        {
            case 0:
            {
                var size = reader.ReadByte();
                var inline = reader.ReadRawBytes(Custom.InlineCapacity);
                if (size > Custom.InlineCapacity)
                {
                    throw new IrohProtocolException(
                        $"An inline custom address claims {size} bytes of {Custom.InlineCapacity}.");
                }

                return inline[..size].ToArray();
            }

            case 1:
                return reader.ReadByteString().ToArray();

            default:
                throw new IrohProtocolException($"Unknown custom address representation {representation}.");
        }
    }

    /// <summary>An endpoint reachable through a relay server.</summary>
    public sealed class Relay : TransportAddr
    {
        internal Relay(RelayUrl url)
        {
            ArgumentNullException.ThrowIfNull(url);
            Url = url;
        }

        /// <summary>The relay's url.</summary>
        public RelayUrl Url { get; }

        /// <inheritdoc/>
        public override uint Variant => 0;

        /// <inheritdoc/>
        public override bool Equals(TransportAddr? other) => other is Relay relay && Url.Equals(relay.Url);

        /// <inheritdoc/>
        public override int GetHashCode() => HashCode.Combine(Variant, Url);

        /// <inheritdoc/>
        public override string ToString() => $"relay:{Url}";

        /// <inheritdoc/>
        protected override void WritePayload(PostcardWriter writer) => writer.WriteString(Url.ToString());

        /// <inheritdoc/>
        protected override int ComparePayload(TransportAddr other) =>
            string.CompareOrdinal(Url.ToString(), ((Relay)other).Url.ToString());
    }

    /// <summary>An endpoint reachable at a socket address.</summary>
    public sealed class Ip : TransportAddr
    {
        internal Ip(IPEndPoint endPoint)
        {
            ArgumentNullException.ThrowIfNull(endPoint);

            if (endPoint.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            {
                throw new ArgumentException(
                    $"'{endPoint}' is neither an IPv4 nor an IPv6 address.", nameof(endPoint));
            }

            EndPoint = endPoint;
        }

        /// <summary>The socket address.</summary>
        public IPEndPoint EndPoint { get; }

        /// <inheritdoc/>
        public override uint Variant => 1;

        /// <inheritdoc/>
        public override bool Equals(TransportAddr? other) => other is Ip ip && EndPoint.Equals(ip.EndPoint);

        /// <inheritdoc/>
        public override int GetHashCode() => HashCode.Combine(Variant, EndPoint);

        /// <inheritdoc/>
        public override string ToString() => $"ip:{EndPoint}";

        /// <inheritdoc/>
        protected override void WritePayload(PostcardWriter writer) => writer.WriteSocketAddress(EndPoint);

        /// <inheritdoc/>
        protected override int ComparePayload(TransportAddr other)
        {
            var them = ((Ip)other).EndPoint;

            // IPv4 sorts before IPv6, then addresses compare as bytes and ports numerically —
            // which is what deriving `Ord` on Rust's `SocketAddr` produces.
            var byFamily = (EndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? 1 : 0)
                .CompareTo(them.AddressFamily == AddressFamily.InterNetworkV6 ? 1 : 0);
            if (byFamily != 0)
            {
                return byFamily;
            }

            Span<byte> ours = stackalloc byte[16];
            Span<byte> theirs = stackalloc byte[16];
            EndPoint.Address.TryWriteBytes(ours, out var ourLength);
            them.Address.TryWriteBytes(theirs, out var theirLength);

            var byAddress = ours[..ourLength].SequenceCompareTo(theirs[..theirLength]);
            return byAddress != 0 ? byAddress : EndPoint.Port.CompareTo(them.Port);
        }
    }

    /// <summary>
    /// An address belonging to a transport this build does not implement, carried through so that
    /// re-encoding an address does not quietly drop ways of reaching a peer.
    /// </summary>
    public sealed class Custom : TransportAddr
    {
        /// <summary>How much address data iroh stores inline rather than on the heap.</summary>
        internal const int InlineCapacity = 30;

        private readonly byte[] _data;

        internal Custom(ulong transportId, byte[] data)
        {
            TransportId = transportId;
            _data = data;
        }

        /// <summary>The transport this address belongs to.</summary>
        public ulong TransportId { get; }

        /// <summary>The opaque address data, whose meaning is the transport's business.</summary>
        public ReadOnlySpan<byte> Data => _data;

        /// <inheritdoc/>
        public override uint Variant => 2;

        /// <summary>Whether iroh would store this address inline.</summary>
        private bool IsInline => _data.Length <= InlineCapacity;

        /// <inheritdoc/>
        public override bool Equals(TransportAddr? other) =>
            other is Custom custom && TransportId == custom.TransportId && _data.AsSpan().SequenceEqual(custom._data);

        /// <inheritdoc/>
        public override int GetHashCode()
        {
            var hash = new HashCode();
            hash.Add(Variant);
            hash.Add(TransportId);
            hash.AddBytes(_data);
            return hash.ToHashCode();
        }

        /// <inheritdoc/>
        public override string ToString() => $"custom:{TransportId:x}_{Convert.ToHexStringLower(_data)}";

        /// <inheritdoc/>
        protected override void WritePayload(PostcardWriter writer)
        {
            writer.WriteVarUInt(TransportId);

            if (IsInline)
            {
                writer.WriteVariant(0);
                writer.WriteByte((byte)_data.Length);

                Span<byte> inline = stackalloc byte[InlineCapacity];
                inline.Clear();
                _data.CopyTo(inline);
                writer.WriteRawBytes(inline);
            }
            else
            {
                writer.WriteVariant(1);
                writer.WriteByteString(_data);
            }
        }

        /// <inheritdoc/>
        protected override int ComparePayload(TransportAddr other)
        {
            var them = (Custom)other;

            var byId = TransportId.CompareTo(them.TransportId);
            if (byId != 0)
            {
                return byId;
            }

            // Matching iroh here means matching a quirk: inline addresses sort before heap ones,
            // and inline addresses compare by length before content, because that is what
            // deriving `Ord` on its storage enum does.
            var byStorage = (IsInline ? 0 : 1).CompareTo(them.IsInline ? 0 : 1);
            if (byStorage != 0)
            {
                return byStorage;
            }

            if (!IsInline)
            {
                return _data.AsSpan().SequenceCompareTo(them._data);
            }

            var byLength = _data.Length.CompareTo(them._data.Length);
            if (byLength != 0)
            {
                return byLength;
            }

            Span<byte> ours = stackalloc byte[InlineCapacity];
            Span<byte> theirs = stackalloc byte[InlineCapacity];
            ours.Clear();
            theirs.Clear();
            _data.CopyTo(ours);
            them._data.CopyTo(theirs);
            return ours.SequenceCompareTo(theirs);
        }
    }
}
