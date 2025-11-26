namespace DiagSessionMcp.Application.Formatting;

using System.Text;
using DiagSessionMcp.Domain.Models;

/// <summary>
/// Builds Markdown tables for disassembly results.
/// </summary>
public static class DisassemblyMarkdownFormatter
{
    public static string Build(DisassemblyResult result)
    {
        ArgumentNullException.ThrowIfNull(result);

        var sb = new StringBuilder();
        
        // Header
        sb.AppendLine($"## Disassembly: {System.IO.Path.GetFileName(result.FilePath)}");
        sb.AppendLine();
        sb.AppendLine($"**Start Address:** `{result.StartAddress:X16}`  ");
        sb.AppendLine($"**End Address:** `{result.EndAddress:X16}`  ");
        sb.AppendLine($"**Architecture:** {result.Architecture}  ");
        sb.AppendLine($"**Syntax:** {result.Syntax}  ");
        sb.AppendLine($"**Total Bytes:** {result.TotalBytes}  ");
        sb.AppendLine($"**Instructions:** {result.Instructions.Count}  ");
        sb.AppendLine();

        // Instructions table
        if (result.Instructions.Count > 0)
        {
            sb.AppendLine("|Address|Bytes|Instruction|");
            sb.AppendLine("|-|-|-|");

            foreach (var instruction in result.Instructions)
            {
                sb.Append("|`");
                sb.Append($"0x{instruction.Address:X16}");
                sb.Append("`|`");
                sb.Append(instruction.BytesHex);
                sb.Append("`|`");
                sb.Append(EscapeMarkdown(instruction.FullInstruction));
                sb.AppendLine("`|");
            }
        }
        else
        {
            sb.AppendLine("*No instructions found at the specified address.*");
        }

        return sb.ToString();
    }

    private static string EscapeMarkdown(string text)
    {
        if (string.IsNullOrEmpty(text))
            return text;

        // Inside code blocks (backticks), we only need to escape backticks themselves
        // Other markdown characters are treated as literal inside code blocks
        return text.Replace("`", "\\`");
    }
}

