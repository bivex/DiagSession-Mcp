namespace DiagSessionMcp.Mcp.Tools;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.Formatting;
using DiagSessionMcp.Application.UseCases;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;
using System.ComponentModel;

/// <summary>
/// MCP tool for disassembling code at a specific address in an executable or DLL file.
/// Supports x86 and x64 architectures using Capstone disassembly engine.
/// NOTE: This tool is disabled. Use DisassembleCallTreeAddressTool instead.
/// </summary>
// [McpServerToolType] // Disabled - use DisassembleCallTreeAddressTool instead
public sealed class DisassembleAddressTool
{
    private readonly DisassembleAddressUseCase _useCase;
    private readonly ILogger<DisassembleAddressTool> _logger;

    public enum OutputFormat
    {
        Markdown,
        Json,
        Combined
    }

    public DisassembleAddressTool(
        DisassembleAddressUseCase useCase,
        ILogger<DisassembleAddressTool> logger)
    {
        _useCase = useCase ?? throw new ArgumentNullException(nameof(useCase));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    // [McpServerTool(Name = "disassemble_address")] // Disabled - use DisassembleCallTreeAddressTool instead
    [Description("Disassembles code at a specific virtual address in an executable or DLL file. " +
                 "Supports x86 and x64 architectures. The address should be a virtual address " +
                 "as it appears in the trace (e.g., 0x00007FF989EA5C1E). Returns Markdown by default, JSON optionally.")]
    public Task<string> DisassembleAddress(
        [Description("Path to the executable or DLL file (e.g., C:\\Windows\\System32\\ntdll.dll)")] 
        string file_path,
        
        [Description("Virtual address to disassemble in hexadecimal format (e.g., 0x00007FF989EA5C1E or 7FF989EA5C1E)")]
        string address,
        
        [Description("Number of instructions to disassemble (default: 10, max: 100)")]
        int instruction_count = 10,
        
        [Description("Output format: markdown (default), json, combined")]
        string? output_format = null,
        
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(file_path))
        {
            throw new ArgumentException("file_path cannot be empty", nameof(file_path));
        }

        if (string.IsNullOrWhiteSpace(address))
        {
            throw new ArgumentException("address cannot be empty", nameof(address));
        }

        // Parse address
        if (!TryParseAddress(address, out var parsedAddress))
        {
            throw new ArgumentException(
                $"Invalid address format: '{address}'. Expected hexadecimal format (e.g., 0x7FF989EA5C1E or 7FF989EA5C1E)",
                nameof(address));
        }

        // Validate instruction count
        if (instruction_count < 1 || instruction_count > 100)
        {
            throw new ArgumentOutOfRangeException(
                nameof(instruction_count),
                "instruction_count must be between 1 and 100");
        }

        return DisassembleAddressInternal(
            file_path,
            parsedAddress,
            instruction_count,
            ParseOutputFormat(output_format),
            cancellationToken);
    }


    private async Task<string> DisassembleAddressInternal(
        string filePath,
        ulong address,
        int instructionCount,
        OutputFormat outputFormat,
        CancellationToken cancellationToken)
    {
        var context = RequestContext.Create();

        try
        {
            _logger.LogInformation(
                "MCP tool invocation: disassemble_address [Path: {Path}, Address: 0x{Address:X16}, InstructionCount: {Count}, Format: {Format}, CorrelationId: {CorrelationId}]",
                filePath,
                address,
                instructionCount,
                outputFormat,
                context.CorrelationId);

            var result = await _useCase.ExecuteAsync(
                filePath,
                address,
                instructionCount,
                context,
                cancellationToken);

            // Build response based on format
            string payload = outputFormat switch
            {
                OutputFormat.Json => BuildJsonResponse(result, context.CorrelationId),
                OutputFormat.Combined => BuildCombinedResponse(result, context.CorrelationId),
                _ => DisassemblyMarkdownFormatter.Build(result) // Markdown (default)
            };

            _logger.LogInformation(
                "MCP tool completed successfully [CorrelationId: {CorrelationId}, Instructions: {Count}, Format: {Format}]",
                context.CorrelationId,
                result.Instructions.Count,
                outputFormat);

            return payload;
        }
        catch (FileNotFoundException ex)
        {
            _logger.LogError(ex, 
                "File not found [Path: {Path}, CorrelationId: {CorrelationId}]",
                filePath, context.CorrelationId);
            
            throw new InvalidOperationException(
                $"FILE_NOT_FOUND: {ex.Message}", ex);
        }
        catch (ArgumentException ex)
        {
            _logger.LogError(ex,
                "Invalid parameters [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                $"INVALID_PARAMS: {ex.Message}", ex);
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning(
                "Disassembly cancelled [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                "TIMEOUT: Disassembly was cancelled or timed out");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Internal error during disassembly [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                $"INTERNAL_ERROR: {ex.Message}", ex);
        }
    }

    private static string BuildJsonResponse(Domain.Models.DisassemblyResult result, string correlationId)
    {
        var response = new
        {
            filePath = result.FilePath,
            startAddress = $"0x{result.StartAddress:X16}",
            endAddress = $"0x{result.EndAddress:X16}",
            architecture = result.Architecture,
            syntax = result.Syntax,
            totalBytes = result.TotalBytes,
            instructionCount = result.Instructions.Count,
            instructions = result.Instructions.Select(i => new
            {
                address = $"0x{i.Address:X16}",
                bytes = i.BytesHex,
                mnemonic = i.Mnemonic,
                operands = i.Operands,
                fullInstruction = i.FullInstruction
            }).ToList(),
            correlationId = correlationId
        };

        return JsonSerializer.Serialize(response, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
    }

    private static string BuildCombinedResponse(Domain.Models.DisassemblyResult result, string correlationId)
    {
        var json = BuildJsonResponse(result, correlationId);
        var markdown = DisassemblyMarkdownFormatter.Build(result);

        var combined = new
        {
            json = JsonSerializer.Deserialize<JsonElement>(json),
            markdown = markdown
        };

        return JsonSerializer.Serialize(combined, new JsonSerializerOptions
        {
            WriteIndented = true,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase
        });
    }

    private static OutputFormat ParseOutputFormat(string? format)
    {
        if (string.IsNullOrWhiteSpace(format))
            return OutputFormat.Markdown;

        return format.Trim().ToLowerInvariant() switch
        {
            "json" => OutputFormat.Json,
            "combined" => OutputFormat.Combined,
            "markdown" => OutputFormat.Markdown,
            _ => throw new ArgumentException(
                $"Invalid output_format '{format}'. Supported values: markdown, json, combined.")
        };
    }

    private static bool TryParseAddress(string address, out ulong result)
    {
        result = 0;

        if (string.IsNullOrWhiteSpace(address))
            return false;

        // Remove common prefixes
        var cleaned = address.Trim();
        if (cleaned.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
            cleaned.StartsWith("0X", StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned.Substring(2);
        }

        // Try parsing as hexadecimal
        return ulong.TryParse(cleaned, System.Globalization.NumberStyles.HexNumber, null, out result);
    }
}

