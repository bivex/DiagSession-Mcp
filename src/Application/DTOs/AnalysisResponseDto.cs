namespace DiagSessionMcp.Application.DTOs;

/// <summary>
/// Complete response DTO for analysis results.
/// Contains call trees, statistics, and metadata.
/// </summary>
public sealed record AnalysisResponseDto
{
    public required Dictionary<uint, CallTreeDto> CallTrees { get; init; }
    public required Dictionary<uint, string> ProcessNames { get; init; }
    public required long TotalSamples { get; init; }
    public required double ProfileIntervalMs { get; init; }
    public required DateTime AnalysisTimestamp { get; init; }
    public required string CorrelationId { get; init; }
    public List<FunctionStatsDto> TopFunctionsByExclusive { get; init; } = new();
    public List<FunctionStatsDto> TopFunctionsByInclusive { get; init; } = new();

    /// <summary>
    /// Creates a response DTO from domain AnalysisResult.
    /// </summary>
    public static AnalysisResponseDto FromDomain(
        Domain.Models.AnalysisResult result,
        string correlationId,
        int maxDepth = int.MaxValue,
        int topCount = 50,
        uint? filterPid = null)
    {
        var callTreeDtos = new Dictionary<uint, CallTreeDto>();
        
        foreach (var (pid, tree) in result.CallTrees)
        {
            if (!filterPid.HasValue || pid == filterPid.Value)
            {
                callTreeDtos[pid] = CallTreeDto.FromDomain(
                    tree, result.TotalSamples, result.ProfileIntervalMs, maxDepth);
            }
        }

        return new AnalysisResponseDto
        {
            CallTrees = callTreeDtos,
            ProcessNames = result.ProcessNames.ToDictionary(kvp => kvp.Key, kvp => kvp.Value),
            TotalSamples = result.TotalSamples,
            ProfileIntervalMs = result.ProfileIntervalMs,
            AnalysisTimestamp = result.AnalysisTimestamp,
            CorrelationId = correlationId,
            TopFunctionsByExclusive = result.GetTopFunctionsByExclusive(topCount, filterPid)
                .Select(FunctionStatsDto.FromDomain)
                .ToList(),
            TopFunctionsByInclusive = result.GetTopFunctionsByInclusive(topCount, filterPid)
                .Select(FunctionStatsDto.FromDomain)
                .ToList()
        };
    }
}

/// <summary>
/// DTO for function statistics.
/// </summary>
public sealed record FunctionStatsDto
{
    public required string FunctionName { get; init; }
    public string? ModuleName { get; init; }
    public required long ExclusiveSamples { get; init; }
    public required long InclusiveSamples { get; init; }
    public required uint ProcessId { get; init; }

    public static FunctionStatsDto FromDomain(Domain.Models.FunctionStats stats) => new()
    {
        FunctionName = stats.GetDisplayName(),
        ModuleName = stats.GetShortModuleName(),
        ExclusiveSamples = stats.ExclusiveSamples,
        InclusiveSamples = stats.InclusiveSamples,
        ProcessId = stats.ProcessId
    };
}
