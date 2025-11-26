namespace DiagSessionMcp.Application.UseCases;

using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Domain.Models;
using Microsoft.Extensions.Logging;

/// <summary>
/// Use case for disassembling code at a specific address in a binary file.
/// Orchestrates disassembly and response mapping.
/// </summary>
public sealed class DisassembleAddressUseCase
{
    private readonly IDisassembler _disassembler;
    private readonly ILogger<DisassembleAddressUseCase> _logger;

    public DisassembleAddressUseCase(
        IDisassembler disassembler,
        ILogger<DisassembleAddressUseCase> logger)
    {
        _disassembler = disassembler ?? throw new ArgumentNullException(nameof(disassembler));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Executes the disassembly use case.
    /// </summary>
    public async Task<DisassemblyResult> ExecuteAsync(
        string filePath,
        ulong address,
        int instructionCount,
        RequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filePath);
        ArgumentNullException.ThrowIfNull(context);

        _logger.LogInformation(
            "Starting disassembly for file {FilePath} at address 0x{Address:X16} [CorrelationId: {CorrelationId}]",
            filePath,
            address,
            context.CorrelationId);

        // Validate file exists
        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException(
                $"File not found: {filePath}", filePath);
        }

        try
        {
            // Execute disassembly
            var result = await _disassembler.DisassembleAsync(
                filePath,
                address,
                instructionCount,
                cancellationToken);

            _logger.LogInformation(
                "Disassembly completed. Instructions: {InstructionCount} [CorrelationId: {CorrelationId}]",
                result.Instructions.Count,
                context.CorrelationId);

            return result;
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning(
                "Disassembly cancelled [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Disassembly failed for file {FilePath} at address 0x{Address:X16} [CorrelationId: {CorrelationId}]",
                filePath,
                address,
                context.CorrelationId);
            throw;
        }
    }
}

