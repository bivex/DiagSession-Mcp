namespace DiagSessionMcp.Application.Formatting;

using System.Globalization;
using System.Text;
using DiagSessionMcp.Application.DTOs;

/// <summary>
/// Builds Markdown tables for analysis responses.
/// </summary>
public static class CallTreeMarkdownFormatter
{
    public static string Build(AnalysisResponseDto response, uint? processFilter = null)
    {
        ArgumentNullException.ThrowIfNull(response);

        var sb = new StringBuilder();
        sb.AppendLine("|Function Name|Total CPU [samples, %]|Self CPU [samples, %]|Module|Category|");
        sb.AppendLine("|-|-|-|-|-|");

        var orderedTrees = response.CallTrees
            .Where(kvp => !processFilter.HasValue || kvp.Key == processFilter.Value)
            .OrderBy(kvp => kvp.Key)
            .ToList();

        foreach (var (processId, tree) in orderedTrees)
        {
            var processName = response.ProcessNames.TryGetValue(processId, out var name)
                ? name
                : tree.FunctionName;

            AppendNode(
                sb,
                tree,
                processName,
                processId,
                depth: 0,
                rootInclusiveSamples: tree.InclusiveSamples == 0 ? 1 : tree.InclusiveSamples);
        }

        return sb.ToString();
    }

    private static void AppendNode(
        StringBuilder sb,
        CallTreeDto node,
        string processName,
        uint processId,
        int depth,
        long rootInclusiveSamples)
    {
        var hasChildren = node.Children.Count > 0;
        var prefix = BuildPrefix(depth);
        var sign = hasChildren ? "+" : "-";
        var displayName = BuildDisplayName(node, processName, processId, depth);

        var totalPercent = Percentage(node.InclusiveSamples, rootInclusiveSamples);
        var selfPercent = Percentage(node.ExclusiveSamples, rootInclusiveSamples);

        var totalCpu = $"{node.InclusiveSamples} ({totalPercent})";
        var selfCpu = $"{node.ExclusiveSamples} ({selfPercent})";
        var moduleName = depth == 0 && hasChildren
            ? "Multiple modules"
            : (string.IsNullOrEmpty(node.ModuleName) ? "Unknown" : node.ModuleName);

        var category = GetCategory(moduleName);

        sb.Append("|");
        sb.Append(prefix);
        sb.Append(' ');
        sb.Append(sign);
        sb.Append(' ');
        sb.Append(displayName);
        sb.Append('|');
        sb.Append(totalCpu);
        sb.Append('|');
        sb.Append(selfCpu);
        sb.Append('|');
        sb.Append(moduleName);
        sb.Append('|');
        sb.Append(category);
        sb.AppendLine("|");

        foreach (var child in node.Children.OrderByDescending(c => c.InclusiveSamples))
        {
            AppendNode(sb, child, processName, processId, depth + 1, rootInclusiveSamples);
        }
    }

    private static string BuildPrefix(int depth)
    {
        if (depth <= 0)
        {
            return "|";
        }

        var sb = new StringBuilder("|", depth * 2 + 1);
        for (int i = 0; i < depth; i++)
        {
            sb.Append(@"\|");
        }

        return sb.ToString();
    }

    private static string BuildDisplayName(CallTreeDto node, string processName, uint processId, int depth)
    {
        if (depth == 0)
        {
            return $"{processName} (PID: {processId})";
        }

        return node.FunctionName;
    }

    private static string Percentage(long part, long total)
    {
        if (total <= 0)
        {
            return "0.00%";
        }

        var percent = part * 100.0 / total;
        return percent.ToString("F2", CultureInfo.InvariantCulture) + "%";
    }

    private static string GetCategory(string moduleName)
    {
        if (string.IsNullOrWhiteSpace(moduleName) || moduleName.Equals("Multiple modules", StringComparison.OrdinalIgnoreCase))
        {
            return string.Empty;
        }

        var normalized = moduleName.ToLowerInvariant();
        if (normalized.Contains("ntdll")
            || normalized.Contains("ntoskrnl")
            || normalized.Contains("kernel")
            || normalized.EndsWith(".sys", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains("wow64")
            || normalized.Contains("win32k"))
        {
            return "Kernel";
        }

        return "User";
    }
}

