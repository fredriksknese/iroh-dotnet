namespace Virsimo.Iroh.Base;

/// <summary>
/// Base class for every error iroh-dotnet raises on purpose.
/// </summary>
/// <remarks>
/// Upstream tracks the fact that its error types leak internals and are inconsistent about what is
/// public (n0-computer/iroh#3359). Here the rule is: callers catch <see cref="IrohException"/> or
/// one of the specific types below, and nothing else escapes the public API by design.
/// </remarks>
public class IrohException : Exception
{
    /// <summary>Creates an exception.</summary>
    public IrohException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>A message could not be parsed, or violated the protocol it belongs to.</summary>
public sealed class IrohProtocolException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public IrohProtocolException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>A connection attempt failed.</summary>
public class IrohConnectException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public IrohConnectException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohConnectException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// A dial could not start because nothing knows where the endpoint is.
/// </summary>
/// <remarks>
/// Dialling an identity that no discovery service can resolve hangs forever upstream
/// (n0-computer/iroh#3492). Here it fails immediately with this exception instead.
/// </remarks>
public sealed class NoAddressesException : IrohConnectException
{
    /// <summary>Creates an exception for the given endpoint.</summary>
    public NoAddressesException(EndpointId endpointId)
        : base($"No addresses known for endpoint {endpointId}, and no discovery service resolved it. " +
               "Supply direct addresses or a relay url, or configure a discovery service.") =>
        EndpointId = endpointId;

    /// <summary>The endpoint that could not be located.</summary>
    public EndpointId EndpointId { get; }
}

/// <summary>The peer failed to prove that it holds the identity it claimed.</summary>
public sealed class IrohAuthenticationException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public IrohAuthenticationException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohAuthenticationException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The connection ended before the operation on it could finish.</summary>
public sealed class IrohConnectionLostException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public IrohConnectionLostException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohConnectionLostException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The stream was closed or reset before the operation on it could finish.</summary>
public sealed class IrohStreamClosedException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public IrohStreamClosedException(string message)
        : base(message)
    {
    }

    /// <summary>Creates an exception wrapping an underlying cause.</summary>
    public IrohStreamClosedException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The endpoint has been closed and can no longer be used.</summary>
public sealed class EndpointClosedException : IrohException
{
    /// <summary>Creates an exception.</summary>
    public EndpointClosedException()
        : base("The endpoint has been closed.")
    {
    }
}
