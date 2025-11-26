namespace DiagSessionMcp.Domain.Models;

/// <summary>
/// Statistics for a single function across all call stacks.
/// Pure domain model with no infrastructure concerns.
/// </summary>
public sealed class FunctionStats
{
    public required ulong Address { get; init; }
    public required uint ProcessId { get; init; }
    public long ExclusiveSamples { get; set; }
    public long InclusiveSamples { get; set; }
    public string? FunctionName { get; set; }
    public string? ModuleName { get; set; }

    /// <summary>
    /// Calculates exclusive CPU time in milliseconds based on profile interval.
    /// </summary>
    public double GetExclusiveTimeMs(double profileIntervalMs) =>
        ExclusiveSamples * profileIntervalMs;

    /// <summary>
    /// Calculates inclusive CPU time in milliseconds based on profile interval.
    /// </summary>
    public double GetInclusiveTimeMs(double profileIntervalMs) =>
        InclusiveSamples * profileIntervalMs;

    /// <summary>
    /// Gets a display name for the function, falling back to address if name unavailable.
    /// </summary>
    public string GetDisplayName() =>
        !string.IsNullOrEmpty(FunctionName)
            ? FunctionName
            : $"0x{Address:X16}";

    /// <summary>
    /// Gets a short module name (filename only, no path).
    /// </summary>
    public string? GetShortModuleName() =>
        !string.IsNullOrEmpty(ModuleName)
            ? Path.GetFileName(ModuleName)
            : null;
}
