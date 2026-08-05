using System.Buffers;
using System.Net.WebSockets;
using Virsimo.Iroh.Base;

namespace Virsimo.Iroh.Relay;

/// <summary>
/// Reads and writes whole relay frames over a websocket.
/// </summary>
/// <remarks>
/// A websocket message can arrive in several fragments, so a reader that ignores
/// <see cref="WebSocketReceiveResult.EndOfMessage"/> will eventually mis-parse a large packet under
/// load. Reassembly is bounded: a peer cannot make the relay buffer without limit.
/// </remarks>
internal static class WebSocketFraming
{
    private const int MaxFrameSize = RelayProtocol.MaxPacketSize + 1024;

    public static async ValueTask SendAsync(
        WebSocket socket,
        ReadOnlyMemory<byte> frame,
        CancellationToken cancellationToken) =>
        await socket.SendAsync(frame, WebSocketMessageType.Binary, endOfMessage: true, cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Reads one complete frame, or returns null when the peer closed the connection cleanly.
    /// </summary>
    public static async ValueTask<byte[]?> ReceiveAsync(WebSocket socket, CancellationToken cancellationToken)
    {
        var buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        try
        {
            using var message = new MemoryStream();

            while (true)
            {
                var result = await socket.ReceiveAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);

                if (result.MessageType == WebSocketMessageType.Close)
                {
                    return null;
                }

                if (message.Length + result.Count > MaxFrameSize)
                {
                    throw new IrohProtocolException(
                        $"Relay frame exceeds the {MaxFrameSize} byte limit.");
                }

                message.Write(buffer, 0, result.Count);

                if (result.EndOfMessage)
                {
                    return message.ToArray();
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
