namespace DiagSessionMcp.Application.DTOs;

/// <summary>
/// Data transfer object for call tree nodes in JSON responses.
/// Optimized for serialization and network transfer.
/// </summary>
public sealed record CallTreeDto
{
    public required string FunctionName { get; init; }
    public string? ModuleName { get; init; }
    public required long InclusiveSamples { get; init; }
    public required long ExclusiveSamples { get; init; }
    public required double InclusivePercent { get; init; }
    public required double ExclusivePercent { get; init; }
    public double InclusiveTimeMs { get; init; }
    public double ExclusiveTimeMs { get; init; }
    public List<CallTreeDto> Children { get; init; } = new();

    /// <summary>
    /// Creates a DTO from a domain CallTreeNode.
    /// </summary>
    public static CallTreeDto FromDomain(
        Domain.Models.CallTreeNode node,
        long totalSamples,
        double profileIntervalMs,
        int maxDepth,
        int currentDepth = 0)
    {
        var moduleShortName = node.ModuleName != null
            ? Path.GetFileName(node.ModuleName)
            : "Unknown";
        var functionDisplayName = node.FunctionName;
        if (string.IsNullOrEmpty(functionDisplayName))
        {
            functionDisplayName = $"{moduleShortName}!0x{node.Address:X16}";
        }

        var dto = new CallTreeDto
        {
            FunctionName = functionDisplayName,
            ModuleName = moduleShortName,
            InclusiveSamples = node.InclusiveSamples,
            ExclusiveSamples = node.ExclusiveSamples,
            InclusivePercent = node.GetInclusivePercent(totalSamples),
            ExclusivePercent = node.GetExclusivePercent(totalSamples),
            InclusiveTimeMs = node.InclusiveSamples * profileIntervalMs,
            ExclusiveTimeMs = node.ExclusiveSamples * profileIntervalMs
        };

        if (currentDepth < maxDepth)
        {
            dto.Children.AddRange(
                node.Children.Values
                    .OrderByDescending(c => c.InclusiveSamples)
                    .Select(c => FromDomain(c, totalSamples, profileIntervalMs, maxDepth, currentDepth + 1))
            );
        }

        return dto;
    }
}
