namespace DiagSessionMcp.Mcp.Tools;

using System;
using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.DTOs;
using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Application.Formatting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;
using System.ComponentModel;
using System.Text.Json;

/// <summary>
/// MCP tool for analyzing .diagsession files and returning call trees.
/// Implements the analyze_call_tree tool with proper schema and error handling.
/// </summary>
[McpServerToolType]
public sealed class AnalyzeCallTreeTool
{
    private readonly AnalyzeDiagSessionUseCase _useCase;
    private readonly ILogger<AnalyzeCallTreeTool> _logger;

    public enum OutputFormat
    {
        Markdown,
        Json,
        Combined
    }

    public AnalyzeCallTreeTool(
        AnalyzeDiagSessionUseCase useCase,
        ILogger<AnalyzeCallTreeTool> logger)
    {
        _useCase = useCase ?? throw new ArgumentNullException(nameof(useCase));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    [McpServerTool(Name = "analyze_call_tree")]
    [Description("Analyzes Windows ETL traces from .diagsession files and returns call tree with CPU sampling data. " +
                 "Supports filtering by process ID and limiting tree depth for efficient responses.")]
    public Task<string> AnalyzeCallTree(
        [Description("Path to .diagsession file or extracted .etl file")] 
        string diagsession_path,
        
        [Description("Maximum depth of call tree to return (default: 10, max: 50)")]
        JsonElement? max_depth = null,
        
        [Description("Filter by specific process ID (optional)")]
        JsonElement? process_id = null,
        
        [Description("Symbol server path (e.g., 'srv*c:\\symbols*https://msdl.microsoft.com/download/symbols')")]
        string? symbol_path = null,
        
        [Description("Timeout per module symbol loading in seconds (default: 30, max: 300)")]
        JsonElement? timeout_seconds = null,
        
        [Description("Maximum symbol size per module in MB (optional, skips large symbols)")]
        JsonElement? max_symbol_size_mb = null,
        
        [Description("Enable verbose logging for debugging")]
        bool verbose = false,

        [Description("Output format: markdown (default), json, combined")]
        string? output_format = null,
        
        CancellationToken cancellationToken = default)
    {
        var normalizedMaxDepth = ConvertToNullableInt("max_depth", ParseNumeric(max_depth));
        var normalizedProcessId = ConvertToNullableUInt("process_id", ParseNumeric(process_id));
        var normalizedTimeoutSeconds = ConvertToNullableInt("timeout_seconds", ParseNumeric(timeout_seconds));
        var normalizedMaxSymbolSize = ParseNumeric(max_symbol_size_mb);

        return AnalyzeCallTreeInternal(
            diagsession_path,
            normalizedMaxDepth,
            normalizedProcessId,
            symbol_path,
            normalizedTimeoutSeconds,
            normalizedMaxSymbolSize,
            verbose,
            ParseOutputFormat(output_format),
            cancellationToken);
    }

    /// <summary>
    /// Strongly typed overload for internal callers/tests to avoid JsonElement plumbing.
    /// </summary>
    public Task<string> AnalyzeCallTree(
        string diagsession_path,
        int? max_depth = null,
        uint? process_id = null,
        string? symbol_path = null,
        int? timeout_seconds = null,
        double? max_symbol_size_mb = null,
        bool verbose = false,
        OutputFormat outputFormat = OutputFormat.Markdown,
        CancellationToken cancellationToken = default)
    {
        return AnalyzeCallTreeInternal(
            diagsession_path,
            max_depth,
            process_id,
            symbol_path,
            timeout_seconds,
            max_symbol_size_mb,
            verbose,
            outputFormat,
            cancellationToken);
    }

    private async Task<string> AnalyzeCallTreeInternal(
        string diagsession_path,
        int? max_depth,
        uint? process_id,
        string? symbol_path,
        int? timeout_seconds,
        double? max_symbol_size_mb,
        bool verbose,
        OutputFormat outputFormat,
        CancellationToken cancellationToken)
    {
        var context = RequestContext.Create();

        try
        {
            _logger.LogInformation(
                "MCP tool invocation: analyze_call_tree [Path: {Path}, PID: {PID}, Depth: {Depth}, SymbolPath: {SymbolPath}, Timeout: {Timeout}, MaxSymbolSizeMB: {MaxSymbol}, Verbose: {Verbose}, Format: {Format}, CorrelationId: {CorrelationId}]",
                diagsession_path,
                process_id,
                max_depth,
                symbol_path,
                timeout_seconds,
                max_symbol_size_mb,
                verbose,
                outputFormat,
                context.CorrelationId);

            var request = new AnalysisRequestDto
            {
                FilePath = diagsession_path,
                MaxDepth = max_depth ?? 10,
                ProcessId = process_id,
                SymbolPath = symbol_path,
                TimeoutSeconds = timeout_seconds ?? 30,
                MaxSymbolSizeMB = max_symbol_size_mb,
                Verbose = verbose
            };

            var response = await _useCase.ExecuteAsync(request, context, cancellationToken);

            string payload = outputFormat switch
            {
                OutputFormat.Json => JsonSerializer.Serialize(response, new JsonSerializerOptions
                {
                    WriteIndented = true,
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase
                }),
                OutputFormat.Combined => JsonSerializer.Serialize(new
                {
                    json = response,
                    markdown = CallTreeMarkdownFormatter.Build(response, request.ProcessId)
                }, new JsonSerializerOptions
                {
                    WriteIndented = true,
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase
                }),
                _ => CallTreeMarkdownFormatter.Build(response, request.ProcessId)
            };

            _logger.LogInformation(
                "MCP tool completed successfully [CorrelationId: {CorrelationId}, CallTrees: {TreeCount}, TotalSamples: {TotalSamples}, JsonBytes: {JsonLength}]",
                context.CorrelationId,
                response.CallTrees.Count,
                response.TotalSamples,
                payload.Length);

            return payload;
        }
        catch (FileNotFoundException ex)
        {
            _logger.LogError(ex, 
                "File not found [Path: {Path}, CorrelationId: {CorrelationId}]",
                diagsession_path, context.CorrelationId);
            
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
                "Analysis cancelled [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                "TIMEOUT: Analysis was cancelled or timed out");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Internal error during analysis [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                $"INTERNAL_ERROR: {ex.Message}", ex);
        }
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

    private static double? ParseNumeric(JsonElement? element)
    {
        if (element is null || element.Value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        var value = element.Value;
        if (value.ValueKind == JsonValueKind.Number)
        {
            if (value.TryGetInt64(out var longValue))
            {
                return longValue;
            }

            if (value.TryGetDouble(out var doubleValue))
            {
                return doubleValue;
            }
        }

        if (value.ValueKind == JsonValueKind.String &&
            double.TryParse(value.GetString(), out var parsed))
        {
            return parsed;
        }

        throw new InvalidOperationException($"Parameter must be numeric. Received '{value}'.");
    }

    private static int? ConvertToNullableInt(string name, double? value)
    {
        if (!value.HasValue)
        {
            return null;
        }

        if (Math.Truncate(value.Value) != value.Value)
        {
            throw new InvalidOperationException($"{name} must be an integer value. Received '{value.Value}'.");
        }

        return Convert.ToInt32(value.Value);
    }

    private static uint? ConvertToNullableUInt(string name, double? value)
    {
        if (!value.HasValue)
        {
            return null;
        }

        if (Math.Truncate(value.Value) != value.Value)
        {
            throw new InvalidOperationException($"{name} must be an integer value. Received '{value.Value}'.");
        }

        if (value.Value < 0)
        {
            throw new InvalidOperationException($"{name} cannot be negative. Received '{value.Value}'.");
        }

        return Convert.ToUInt32(value.Value);
    }
}
