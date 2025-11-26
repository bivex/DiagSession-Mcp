namespace DiagSessionMcp.Mcp.Tools;

using System;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.Formatting;
using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Infrastructure.Utilities;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;
using System.ComponentModel;

/// <summary>
/// MCP tool for disassembling addresses from call tree analysis.
/// Accepts a virtual address and module name, locates the module file, and disassembles the address.
/// </summary>
[McpServerToolType]
public sealed class DisassembleCallTreeAddressTool
{
    private readonly DisassembleAddressUseCase _useCase;
    private readonly ILogger<DisassembleCallTreeAddressTool> _logger;

    public enum OutputFormat
    {
        Markdown,
        Json,
        Combined
    }

    public DisassembleCallTreeAddressTool(
        DisassembleAddressUseCase useCase,
        ILogger<DisassembleCallTreeAddressTool> logger)
    {
        _useCase = useCase ?? throw new ArgumentNullException(nameof(useCase));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }
    
    // [McpServerTool(Name = "disassemble_call_tree_address")]
    [Description("Disassembles code at a virtual address from call tree analysis. " +
                 "IMPORTANT: This tool requires a hexadecimal ADDRESS from the call tree (e.g., '0x00007FF989EA5C1E'), " +
                 "NOT a function name. If you see a function name in the call tree, look for the address value " +
                 "associated with it (usually shown as '0x...' format). " +
                 "Accepts a virtual address and module name, locates the module file " +
                 "(searches in standard directories, near PDB files, and additional paths), " +
                 "and disassembles the address. Returns Markdown by default, JSON optionally.")]
    public Task<string> DisassembleCallTreeAddress(
        [Description("Virtual address in hexadecimal format from call tree (e.g., '0x00007FF989EA5C1E' or '0x0000000000572385'). " +
                     "IMPORTANT: Use the address value, NOT the function name. " +
                     "If the call tree shows 'CpupSyscallStub' or similar function names, " +
                     "you need to find the corresponding address (usually shown as '0x...' in the call tree).")]
        string address,
        
        [Description("Module name (e.g., 'ntdll.dll', 'kernelbase.dll', 'interruptestimator.exe')")]
        string module_name,
        
        [Description("Number of instructions to disassemble (default: 10, max: 100)")]
        int instruction_count = 10,
        
        [Description("Output format: markdown (default), json, combined")]
        string? output_format = null,
        
        [Description("Additional search paths for module file (semicolon-separated, e.g., 'C:\\MyApp\\bin;C:\\Symbols'). " +
                     "TIP: If you analyzed a .diagsession file, add the directory containing that file here. " +
                     "The module is often in the same directory as the .diagsession file or nearby.")]
        string? additional_search_paths = null,
        
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(address))
        {
            throw new ArgumentException("address cannot be empty", nameof(address));
        }

        if (string.IsNullOrWhiteSpace(module_name))
        {
            throw new ArgumentException("module_name cannot be empty", nameof(module_name));
        }

        // Parse address
        if (!TryParseAddress(address, out var parsedAddress))
        {
            // Check if it looks like a function name instead of an address
            if (IsLikelyFunctionName(address))
            {
                throw new ArgumentException(
                    $"Invalid address format: '{address}' appears to be a function name, not an address. " +
                    $"This tool requires a hexadecimal address from the call tree (e.g., '0x00007FF989EA5C1E' or '0x0000000000572385'). " +
                    $"Function names like '{address}' cannot be disassembled directly. " +
                    $"Please use the address value from the call tree, not the function name.",
                    nameof(address));
            }
            
            throw new ArgumentException(
                $"Invalid address format: '{address}'. Expected hexadecimal format (e.g., 0x7FF989EA5C1E or 7FF989EA5C1E). " +
                $"If you provided a function name, please use the address value from the call tree instead.",
                nameof(address));
        }

        // Validate instruction count
        if (instruction_count < 1 || instruction_count > 100)
        {
            throw new ArgumentOutOfRangeException(
                nameof(instruction_count),
                "instruction_count must be between 1 and 100");
        }

        // Parse additional search paths
        var searchPaths = ParseAdditionalSearchPaths(additional_search_paths);

        return DisassembleCallTreeAddressInternal(
            parsedAddress,
            module_name,
            instruction_count,
            ParseOutputFormat(output_format),
            searchPaths,
            cancellationToken);
    }

    private async Task<string> DisassembleCallTreeAddressInternal(
        ulong address,
        string moduleName,
        int instructionCount,
        OutputFormat outputFormat,
        IEnumerable<string>? additionalSearchPaths,
        CancellationToken cancellationToken)
    {
        var context = RequestContext.Create();

        try
        {
            _logger.LogInformation(
                "MCP tool invocation: disassemble_call_tree_address [Address: 0x{Address:X16}, Module: {Module}, InstructionCount: {Count}, Format: {Format}, CorrelationId: {CorrelationId}]",
                address,
                moduleName,
                instructionCount,
                outputFormat,
                context.CorrelationId);

            // Locate module file
            var modulePath = ModuleLocator.LocateModule(moduleName, additionalSearchPaths);
            if (modulePath == null)
            {
                var searchInfo = additionalSearchPaths != null && additionalSearchPaths.Any()
                    ? $"Searched in standard Windows directories, symbol paths, and additional paths: {string.Join("; ", additionalSearchPaths)}"
                    : "Searched in standard Windows directories, symbol paths (including _NT_SYMBOL_PATH), and current directory recursively.";
                
                // Build helpful error message with suggestions
                var errorMessage = $"Module '{moduleName}' not found. {searchInfo}\n\n" +
                    "Suggestions to locate the module:\n" +
                    "1. If you analyzed a .diagsession file, try adding the directory containing the .diagsession file " +
                    "   to 'additional_search_paths' parameter (e.g., 'C:\\Path\\To\\Diagsession\\Directory')\n" +
                    "2. If you have a PDB file for this module, the .exe/.dll is usually in the same directory as the .pdb file. " +
                    "   Add that directory to 'additional_search_paths'\n" +
                    "3. If you know where the module is located, provide the full path or add its directory to 'additional_search_paths'\n" +
                    "4. For user applications, the module is often in the same directory as the .diagsession file or in the build output directory";
                
                throw new FileNotFoundException(errorMessage);
            }

            _logger.LogDebug(
                "Located module '{Module}' at path: {Path} [CorrelationId: {CorrelationId}]",
                moduleName, modulePath, context.CorrelationId);

            // Disassemble using the use case
            var result = await _useCase.ExecuteAsync(
                modulePath,
                address,
                instructionCount,
                context,
                cancellationToken);

            // Build response based on format
            string payload = outputFormat switch
            {
                OutputFormat.Json => BuildJsonResponse(result, context.CorrelationId, moduleName),
                OutputFormat.Combined => BuildCombinedResponse(result, context.CorrelationId, moduleName),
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
                "Module not found [Module: {Module}, CorrelationId: {CorrelationId}]",
                moduleName, context.CorrelationId);
            
            throw new InvalidOperationException(
                $"MODULE_NOT_FOUND: {ex.Message}", ex);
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

    private static string BuildJsonResponse(Domain.Models.DisassemblyResult result, string correlationId, string moduleName)
    {
        var response = new
        {
            moduleName = moduleName,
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

    private static string BuildCombinedResponse(Domain.Models.DisassemblyResult result, string correlationId, string moduleName)
    {
        var json = BuildJsonResponse(result, correlationId, moduleName);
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

    private static IEnumerable<string>? ParseAdditionalSearchPaths(string? paths)
    {
        if (string.IsNullOrWhiteSpace(paths))
            return null;

        return paths
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(p => !string.IsNullOrWhiteSpace(p));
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

    private static bool IsLikelyFunctionName(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return false;

        var trimmed = value.Trim();
        
        // Function names typically:
        // 1. Start with a letter
        // 2. Contain letters, numbers, and underscores
        // 3. Don't start with "0x" or "0X"
        // 4. Are not purely hexadecimal digits
        
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("0X", StringComparison.OrdinalIgnoreCase))
        {
            return false; // Looks like an address
        }

        // Check if it starts with a letter (common for function names)
        if (trimmed.Length > 0 && char.IsLetter(trimmed[0]))
        {
            // Check if it contains non-hexadecimal characters (like letters beyond A-F)
            // or if it's too short to be a meaningful address
            if (trimmed.Length < 8) // Addresses are usually longer
            {
                return true; // Likely a function name
            }

            // Check for common function name patterns
            if (trimmed.Contains('_') || 
                trimmed.Any(c => char.IsLetter(c) && !IsHexDigit(c)))
            {
                return true; // Contains underscore or non-hex letters
            }
        }

        return false;
    }

    private static bool IsHexDigit(char c)
    {
        return (c >= '0' && c <= '9') || 
               (c >= 'A' && c <= 'F') || 
               (c >= 'a' && c <= 'f');
    }
}

