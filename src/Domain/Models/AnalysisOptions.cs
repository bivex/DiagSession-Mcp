namespace DiagSessionMcp.Domain.Models;

/// <summary>
/// Configuration options for ETL analysis.
/// Immutable value object representing analysis parameters.
/// </summary>
public sealed record AnalysisOptions
{
    public int? MaxDepth { get; init; }
    public uint? ProcessIdFilter { get; init; }
    public string? SymbolPath { get; init; }
    public int TimeoutSeconds { get; init; } = 30;
    public double? MaxSymbolSizeMB { get; init; }
    public bool Verbose { get; init; }

    /// <summary>
    /// Validates the options and returns validation errors if any.
    /// </summary>
    public IEnumerable<string> Validate()
    {
        if (MaxDepth.HasValue && MaxDepth.Value < 1)
            yield return "MaxDepth must be at least 1";

        if (TimeoutSeconds < 1 || TimeoutSeconds > 300)
            yield return "TimeoutSeconds must be between 1 and 300";

        if (MaxSymbolSizeMB.HasValue && MaxSymbolSizeMB.Value <= 0)
            yield return "MaxSymbolSizeMB must be positive";
    }

    /// <summary>
    /// Creates default options for analysis.
    /// </summary>
    public static AnalysisOptions CreateDefault() => new()
    {
        TimeoutSeconds = 30,
        Verbose = false
    };
}
