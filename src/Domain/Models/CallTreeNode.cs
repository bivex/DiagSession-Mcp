namespace DiagSessionMcp.Domain.Models;

/// <summary>
/// Represents a node in the call tree hierarchy.
/// Immutable domain model with no infrastructure dependencies.
/// </summary>
public sealed class CallTreeNode
{
    public required string FunctionKey { get; init; }
    public ulong Address { get; init; }
    public string? FunctionName { get; set; }
    public string? ModuleName { get; set; }
    public long InclusiveSamples { get; set; }
    public long ExclusiveSamples { get; set; }
    
    public CallTreeNode? Parent { get; set; }
    public Dictionary<string, CallTreeNode> Children { get; init; } = new();

    /// <summary>
    /// Calculates inclusive percentage relative to total samples.
    /// </summary>
    public double GetInclusivePercent(long totalSamples) =>
        totalSamples > 0 ? (InclusiveSamples * 100.0) / totalSamples : 0;

    /// <summary>
    /// Calculates exclusive percentage relative to total samples.
    /// </summary>
    public double GetExclusivePercent(long totalSamples) =>
        totalSamples > 0 ? (ExclusiveSamples * 100.0) / totalSamples : 0;

    /// <summary>
    /// Prunes the tree to a maximum depth for efficient serialization.
    /// </summary>
    public CallTreeNode PruneToDepth(int maxDepth, int currentDepth = 0)
    {
        var pruned = new CallTreeNode
        {
            FunctionKey = FunctionKey,
            Address = Address,
            FunctionName = FunctionName,
            ModuleName = ModuleName,
            InclusiveSamples = InclusiveSamples,
            ExclusiveSamples = ExclusiveSamples
        };

        if (currentDepth < maxDepth)
        {
            foreach (var (key, child) in Children.OrderByDescending(c => c.Value.InclusiveSamples))
            {
                pruned.Children[key] = child.PruneToDepth(maxDepth, currentDepth + 1);
            }
        }

        return pruned;
    }
}
