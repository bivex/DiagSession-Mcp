namespace DiagSessionMcp.Mcp.Tools;

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Domain.Interfaces;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;
using System.ComponentModel;

/// <summary>
/// MCP tool for searching Process IDs (PIDs) by process name in .diagsession files.
/// Scans the trace to find all processes matching the given name.
/// </summary>
[McpServerToolType]
public sealed class SearchPidByProcessNameTool
{
    private readonly IDiagSessionExtractor _extractor;
    private readonly ILogger<SearchPidByProcessNameTool> _logger;

    public SearchPidByProcessNameTool(
        IDiagSessionExtractor extractor,
        ILogger<SearchPidByProcessNameTool> logger)
    {
        _extractor = extractor ?? throw new ArgumentNullException(nameof(extractor));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    [McpServerTool(Name = "search_pid_by_process_name")]
    [Description("Searches for Process IDs (PIDs) by process name in .diagsession or .etl files. " +
                 "Returns all matching PIDs found in the trace. Supports case-insensitive matching.")]
    public Task<string> SearchPidByProcessName(
        [Description("Path to .diagsession file or extracted .etl file")] 
        string diagsession_path,
        
        [Description("Process name to search for (e.g., 'chrome.exe', 'notepad'). Case-insensitive by default.")]
        string process_name,
        
        [Description("Enable case-sensitive matching (default: false, case-insensitive)")]
        bool case_sensitive = false,
        
        [Description("Enable exact match only (default: false, matches if process name contains the search term)")]
        bool exact_match = false,
        
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(process_name))
        {
            throw new ArgumentException("process_name cannot be empty", nameof(process_name));
        }

        return SearchPidByProcessNameInternal(
            diagsession_path,
            process_name,
            case_sensitive,
            exact_match,
            cancellationToken);
    }

    private async Task<string> SearchPidByProcessNameInternal(
        string diagsessionPath,
        string processName,
        bool caseSensitive,
        bool exactMatch,
        CancellationToken cancellationToken)
    {
        var context = RequestContext.Create();

        try
        {
            _logger.LogInformation(
                "MCP tool invocation: search_pid_by_process_name [Path: {Path}, ProcessName: {ProcessName}, CaseSensitive: {CaseSensitive}, ExactMatch: {ExactMatch}, CorrelationId: {CorrelationId}]",
                diagsessionPath,
                processName,
                caseSensitive,
                exactMatch,
                context.CorrelationId);

            // Check file exists
            if (!File.Exists(diagsessionPath))
            {
                throw new FileNotFoundException(
                    $"File not found: {diagsessionPath}", diagsessionPath);
            }

            // Extract or open ETL file
            Stream etlStream;
            bool isDiagSession = diagsessionPath.EndsWith(".diagsession", 
                StringComparison.OrdinalIgnoreCase);

            if (isDiagSession)
            {
                _logger.LogInformation(
                    "Extracting ETL from .diagsession archive [CorrelationId: {CorrelationId}]",
                    context.CorrelationId);

                await using var diagSessionStream = File.OpenRead(diagsessionPath);
                etlStream = await _extractor.ExtractEtlAsync(
                    diagSessionStream, cancellationToken);
            }
            else
            {
                _logger.LogInformation(
                    "Opening ETL file directly [CorrelationId: {CorrelationId}]",
                    context.CorrelationId);

                etlStream = File.OpenRead(diagsessionPath);
            }

            // Scan for processes
            var matchingPids = await ScanForProcessesAsync(
                etlStream,
                processName,
                caseSensitive,
                exactMatch,
                cancellationToken);

            // Build response - convert tuples to anonymous objects for proper JSON serialization
            var matchingPidsList = matchingPids.OrderBy(p => p.pid).Select(p => new
            {
                pid = p.pid,
                processName = p.processName
            }).ToList();

            _logger.LogInformation(
                "Found {MatchCount} matching processes [CorrelationId: {CorrelationId}]",
                matchingPids.Count,
                context.CorrelationId);

            foreach (var match in matchingPidsList)
            {
                _logger.LogInformation(
                    "Match: PID={Pid}, ProcessName={ProcessName} [CorrelationId: {CorrelationId}]",
                    match.pid,
                    match.processName,
                    context.CorrelationId);
            }

            var response = new
            {
                processName = processName,
                caseSensitive = caseSensitive,
                exactMatch = exactMatch,
                matchingPids = matchingPidsList,
                totalMatches = matchingPids.Count,
                correlationId = context.CorrelationId
            };

            var json = JsonSerializer.Serialize(response, new JsonSerializerOptions
            {
                WriteIndented = true,
                PropertyNamingPolicy = JsonNamingPolicy.CamelCase
            });

            _logger.LogInformation(
                "MCP tool completed successfully [CorrelationId: {CorrelationId}, Matches: {MatchCount}, JsonLength: {JsonLength}]",
                context.CorrelationId,
                matchingPids.Count,
                json.Length);

            return json;
        }
        catch (FileNotFoundException ex)
        {
            _logger.LogError(ex, 
                "File not found [Path: {Path}, CorrelationId: {CorrelationId}]",
                diagsessionPath, context.CorrelationId);
            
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
                "Search cancelled [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                "TIMEOUT: Search was cancelled or timed out");
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Internal error during search [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            
            throw new InvalidOperationException(
                $"INTERNAL_ERROR: {ex.Message}", ex);
        }
    }

    private async Task<List<(uint pid, string processName)>> ScanForProcessesAsync(
        Stream etlStream,
        string searchName,
        bool caseSensitive,
        bool exactMatch,
        CancellationToken cancellationToken)
    {
        // Save ETL to temp file (TraceEvent requires file path)
        var tempEtlPath = Path.GetTempFileName() + ".etl";
        var tempEtlxPath = Path.ChangeExtension(tempEtlPath, ".etlx");

        try
        {
            // Write stream to temp file
            using (var fileStream = File.Create(tempEtlPath))
            {
                await etlStream.CopyToAsync(fileStream, cancellationToken);
            }

            _logger.LogInformation("Converting ETL to ETLX for process scanning");
            TraceLog.CreateFromEventTraceLogFile(tempEtlPath, tempEtlxPath);

            // Open TraceLog
            using var traceLog = TraceLog.OpenOrConvert(tempEtlxPath);

            // Dictionary to store unique PID -> ProcessName mappings
            var processMap = new Dictionary<uint, string>();

            // Prepare comparison
            var comparison = caseSensitive 
                ? StringComparison.Ordinal 
                : StringComparison.OrdinalIgnoreCase;

            // Process events to find all processes
            using (var source = traceLog.Events.GetSource())
            {
                var kernelParser = new KernelTraceEventParser(source);

                // Handle StackWalk events
                kernelParser.StackWalkStack += (StackWalkStackTraceData data) =>
                {
                    if (cancellationToken.IsCancellationRequested)
                        return;

                    uint processId = (uint)data.ProcessID;
                    if (!processMap.ContainsKey(processId) && !string.IsNullOrEmpty(data.ProcessName))
                    {
                        processMap[processId] = data.ProcessName;
                    }
                };

                // Handle PerfInfo sample events
                kernelParser.PerfInfoSample += (SampledProfileTraceData data) =>
                {
                    if (cancellationToken.IsCancellationRequested)
                        return;

                    uint processId = (uint)data.ProcessID;
                    if (!processMap.ContainsKey(processId) && !string.IsNullOrEmpty(data.ProcessName))
                    {
                        processMap[processId] = data.ProcessName;
                    }
                };

                // Process the trace
                source.Process();
            }

            cancellationToken.ThrowIfCancellationRequested();

            _logger.LogInformation(
                "Scanned trace, found {ProcessCount} unique processes",
                processMap.Count);

            // Filter matching processes
            var matchingPids = new List<(uint pid, string processName)>();

            _logger.LogInformation(
                "Searching for process name '{SearchName}' (caseSensitive: {CaseSensitive}, exactMatch: {ExactMatch})",
                searchName,
                caseSensitive,
                exactMatch);

            foreach (var kvp in processMap)
            {
                var pid = kvp.Key;
                var processName = kvp.Value;

                bool matches;
                if (exactMatch)
                {
                    matches = string.Equals(processName, searchName, comparison);
                }
                else
                {
                    // Check if process name contains the search term
                    // Also check just the filename (without path) for better matching
                    var fileName = Path.GetFileName(processName);
                    matches = processName.Contains(searchName, comparison) ||
                             fileName.Contains(searchName, comparison);
                }

                if (matches)
                {
                    _logger.LogInformation(
                        "Found matching process: PID={Pid}, ProcessName={ProcessName}",
                        pid,
                        processName);
                    matchingPids.Add((pid, processName));
                }
            }

            _logger.LogInformation(
                "Filtering complete: {MatchCount} matches found out of {TotalProcesses} processes",
                matchingPids.Count,
                processMap.Count);

            return matchingPids;
        }
        finally
        {
            // Cleanup temp files
            try
            {
                if (File.Exists(tempEtlPath))
                    File.Delete(tempEtlPath);
                if (File.Exists(tempEtlxPath))
                    File.Delete(tempEtlxPath);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to delete temporary files");
            }
        }
    }
}

