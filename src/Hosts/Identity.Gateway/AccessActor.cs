using Identity.Application.Authorization;

namespace Identity.Gateway;

/// <summary>
/// The caller of an authorization request: its <c>sub</c> for the audit columns and the request
/// correlation id. A background change has neither.
/// </summary>
internal sealed class HttpAccessActor(IHttpContextAccessor accessor) : IAccessActor
{
    public string? ActorSub => accessor.HttpContext?.User.FindFirst("sub")?.Value;

    public string? CorrelationId => accessor.HttpContext?.TraceIdentifier;
}
