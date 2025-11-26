namespace DiagSessionMcp.Domain.Models;

/// <summary>
/// Result of disassembling code at a specific address.
/// Pure domain model with no infrastructure concerns.
/// </summary>
public sealed class DisassemblyResult
{
    public required string FilePath { get; init; }
    public required ulong StartAddress { get; init; }
    public required List<DisassembledInstruction> Instructions { get; init; }
    public required string Architecture { get; init; }
    public required string Syntax { get; init; }
    public DateTime DisassemblyTimestamp { get; init; } = DateTime.UtcNow;

    /// <summary>
    /// Gets the total number of bytes disassembled.
    /// </summary>
    public int TotalBytes => Instructions.Sum(i => i.Bytes.Length);

    /// <summary>
    /// Gets the end address (start + total bytes).
    /// </summary>
    public ulong EndAddress => StartAddress + (ulong)TotalBytes;
}

/// <summary>
/// A single disassembled instruction.
/// </summary>
public sealed class DisassembledInstruction
{
    public required ulong Address { get; init; }
    public required byte[] Bytes { get; init; }
    public required string Mnemonic { get; init; }
    public required string Operands { get; init; }
    public string? Comment { get; init; }

    /// <summary>
    /// Gets the full instruction string (mnemonic + operands).
    /// </summary>
    public string FullInstruction => string.IsNullOrWhiteSpace(Operands)
        ? Mnemonic
        : $"{Mnemonic} {Operands}";

    /// <summary>
    /// Gets the bytes as a hexadecimal string.
    /// </summary>
    public string BytesHex => string.Join(" ", Bytes.Select(b => b.ToString("X2")));
}

