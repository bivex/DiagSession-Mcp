namespace DiagSessionMcp.Domain.Interfaces;

using DiagSessionMcp.Domain.Models;

/// <summary>
/// Domain interface for disassembling binary code at a specific address.
/// Implementations must be stateless and thread-safe.
/// </summary>
public interface IDisassembler
{
    /// <summary>
    /// Disassembles code at the specified address in a binary file.
    /// </summary>
    /// <param name="filePath">Path to the executable or DLL file</param>
    /// <param name="address">Virtual address to disassemble (e.g., 0x00007FF989EA5C1E)</param>
    /// <param name="instructionCount">Number of instructions to disassemble (default: 10, max: 100)</param>
    /// <param name="cancellationToken">Cancellation token</param>
    /// <returns>Disassembly result with instructions</returns>
    /// <exception cref="ArgumentNullException">If filePath is null</exception>
    /// <exception cref="FileNotFoundException">If file does not exist</exception>
    /// <exception cref="InvalidOperationException">If disassembly fails</exception>
    /// <exception cref="OperationCanceledException">If operation is cancelled</exception>
    Task<DisassemblyResult> DisassembleAsync(
        string filePath,
        ulong address,
        int instructionCount = 10,
        CancellationToken cancellationToken = default);
}

