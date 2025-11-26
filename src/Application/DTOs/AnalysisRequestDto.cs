namespace DiagSessionMcp.Application.DTOs;

/// <summary>
/// Data transfer object for analysis requests.
/// Decoupled from MCP protocol schemas and domain models.
/// </summary>
public sealed record AnalysisRequestDto
{
    public required string FilePath { get; init; }
    public int? MaxDepth { get; init; }
    public uint? ProcessId { get; init; }
    public string? SymbolPath { get; init; }
    public int TimeoutSeconds { get; init; } = 30;
    public double? MaxSymbolSizeMB { get; init; }
    public bool Verbose { get; init; }

    /// <summary>
    /// Validates the request and returns validation errors.
    /// </summary>
    public IEnumerable<string> Validate()
    {
        if (string.IsNullOrWhiteSpace(FilePath))
            yield return "FilePath is required";

        if (MaxDepth.HasValue && MaxDepth.Value < 1)
            yield return "MaxDepth must be at least 1";

        if (TimeoutSeconds < 1 || TimeoutSeconds > 300)
            yield return "TimeoutSeconds must be between 1 and 300";

        if (MaxSymbolSizeMB.HasValue && MaxSymbolSizeMB.Value <= 0)
            yield return "MaxSymbolSizeMB must be positive";
    }
}
