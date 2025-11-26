namespace DiagSessionMcp.Domain.Models;

/// <summary>
/// Complete result of ETL trace analysis.
/// Aggregates all analysis outputs in a single domain object.
/// </summary>
public sealed class AnalysisResult
{
    public required Dictionary<uint, CallTreeNode> CallTrees { get; init; }
    public required Dictionary<string, FunctionStats> FunctionStats { get; init; }
    public required Dictionary<uint, string> ProcessNames { get; init; }
    public required long TotalSamples { get; init; }
    public required double ProfileIntervalMs { get; init; }
    public DateTime AnalysisTimestamp { get; init; } = DateTime.UtcNow;

    /// <summary>
    /// Gets the call tree for a specific process, or null if not found.
    /// </summary>
    public CallTreeNode? GetCallTreeForProcess(uint processId) =>
        CallTrees.TryGetValue(processId, out var tree) ? tree : null;

    /// <summary>
    /// Gets top functions by exclusive samples.
    /// </summary>
    public IEnumerable<FunctionStats> GetTopFunctionsByExclusive(int count, uint? filterPid = null)
    {
        var query = FunctionStats.Values.AsEnumerable();
        if (filterPid.HasValue)
            query = query.Where(f => f.ProcessId == filterPid.Value);
        
        return query.OrderByDescending(f => f.ExclusiveSamples).Take(count);
    }

    /// <summary>
    /// Gets top functions by inclusive samples.
    /// </summary>
    public IEnumerable<FunctionStats> GetTopFunctionsByInclusive(int count, uint? filterPid = null)
    {
        var query = FunctionStats.Values.AsEnumerable();
        if (filterPid.HasValue)
            query = query.Where(f => f.ProcessId == filterPid.Value);
        
        return query.OrderByDescending(f => f.InclusiveSamples).Take(count);
    }
}
