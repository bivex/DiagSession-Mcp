namespace DiagSessionMcp.Application.Common;

/// <summary>
/// Request context propagated through all application layers.
/// Contains correlation ID, user identity, and authorization information.
/// </summary>
public sealed record RequestContext
{
    public required string CorrelationId { get; init; }
    public string? UserId { get; init; }
    public string? WorkspaceId { get; init; }
    public DateTime RequestTime { get; init; } = DateTime.UtcNow;
    public IReadOnlyDictionary<string, string> Permissions { get; init; } = 
        new Dictionary<string, string>();

    /// <summary>
    /// Creates a new request context with a generated correlation ID.
    /// </summary>
    public static RequestContext Create(string? userId = null, string? workspaceId = null) => new()
    {
        CorrelationId = Guid.NewGuid().ToString("N"),
        UserId = userId,
        WorkspaceId = workspaceId
    };

    /// <summary>
    /// Checks if the user has a specific permission.
    /// </summary>
    public bool HasPermission(string permission) =>
        Permissions.ContainsKey(permission);
}
