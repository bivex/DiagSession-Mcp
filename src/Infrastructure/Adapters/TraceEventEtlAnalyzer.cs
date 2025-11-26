namespace DiagSessionMcp.Infrastructure.Adapters;

using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Domain.Models;
using DiagSessionMcp.Infrastructure.Services;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Etlx;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Extensions.Logging;
using System.Linq;
using System.Reflection;
using System.Text;

/// <summary>
/// Adapter that wraps Microsoft.Diagnostics.Tracing.TraceEvent library.
/// Implements IEtlAnalyzer by encapsulating all TraceEvent API details.
/// </summary>
public sealed class TraceEventEtlAnalyzer : IEtlAnalyzer
{
    private readonly ILogger<TraceEventEtlAnalyzer> _logger;
    private readonly PdblisterSymbolWarmer? _symbolWarmer;
    private const int MaxStacksForSymbolHeuristics = 10_000;
    private const double HotModulePercentThreshold = 2.0;

    public TraceEventEtlAnalyzer(
        ILogger<TraceEventEtlAnalyzer> logger,
        PdblisterSymbolWarmer? symbolWarmer = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _symbolWarmer = symbolWarmer;
    }

    public async Task<AnalysisResult> AnalyzeAsync(
        Stream etlStream,
        AnalysisOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(etlStream);
        ArgumentNullException.ThrowIfNull(options);

        // Validate options
        var validationErrors = options.Validate().ToList();
        if (validationErrors.Any())
            throw new ArgumentException($"Invalid options: {string.Join(", ", validationErrors)}");

        return await AnalyzeEtlInternalAsync(etlStream, options, cancellationToken);
    }

    private async Task<AnalysisResult> AnalyzeEtlInternalAsync(
        Stream etlStream,
        AnalysisOptions options,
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
                etlStream.CopyTo(fileStream);
            }

            // Configure symbol path if provided
            ConfigureSymbolPath(options.SymbolPath, options.Verbose);

            _logger.LogInformation("Converting ETL to ETLX for symbol resolution");
            TraceLog.CreateFromEventTraceLogFile(tempEtlPath, tempEtlxPath);

            // Open TraceLog
            using var traceLog = TraceLog.OpenOrConvert(tempEtlxPath);

            // Load symbols for better function name resolution
            await LoadSymbolsForTraceAsync(traceLog, options, cancellationToken);

            // Build data structures
            var functionStats = new Dictionary<string, FunctionStats>();
            var processNames = new Dictionary<uint, string>();
            var callTrees = new Dictionary<uint, CallTreeNode>();
            long totalStacks = 0;

            // Process events
            using (var source = traceLog.Events.GetSource())
            {
                var kernelParser = new KernelTraceEventParser(source);

                // Handle StackWalk events
                kernelParser.StackWalkStack += (StackWalkStackTraceData data) =>
                {
                    if (cancellationToken.IsCancellationRequested)
                        return;

                    totalStacks++;

                    // Filter by PID if specified
                    if (options.ProcessIdFilter.HasValue && 
                        data.ProcessID != options.ProcessIdFilter.Value)
                        return;

                    uint processId = (uint)data.ProcessID;
                    if (!processNames.ContainsKey(processId))
                    {
                        processNames[processId] = data.ProcessName ?? $"PID {processId}";
                    }

                    // Get call stack
                    var callStackIndex = data.CallStackIndex();
                    if (callStackIndex != CallStackIndex.Invalid)
                    {
                        var callStack = traceLog.CallStacks[callStackIndex];
                        if (callStack != null)
                        {
                            ProcessCallStack(
                                callStack, 
                                traceLog, 
                                processId, 
                                processNames, 
                                functionStats, 
                                callTrees);
                        }
                    }
                };

                // Handle PerfInfo sample events
                kernelParser.PerfInfoSample += (SampledProfileTraceData data) =>
                {
                    if (cancellationToken.IsCancellationRequested)
                        return;

                    totalStacks++;

                    uint processId = (uint)data.ProcessID;
                    if (options.ProcessIdFilter.HasValue && 
                        processId != options.ProcessIdFilter.Value)
                        return;

                    if (!processNames.ContainsKey(processId))
                    {
                        processNames[processId] = data.ProcessName ?? $"PID {processId}";
                    }

                    var callStackIndex = data.CallStackIndex();
                    if (callStackIndex != CallStackIndex.Invalid)
                    {
                        var callStack = traceLog.CallStacks[callStackIndex];
                        if (callStack != null)
                        {
                            ProcessCallStack(
                                callStack, 
                                traceLog, 
                                processId, 
                                processNames, 
                                functionStats, 
                                callTrees);
                        }
                    }
                };

                // Process the trace
                source.Process();

                // After processing, try to resolve any remaining anonymous symbols
                ResolveFunctionNames(traceLog, functionStats, options.Verbose);
                UpdateCallTreeNames(callTrees, functionStats);
            }

            cancellationToken.ThrowIfCancellationRequested();

            _logger.LogInformation(
                "Processed {TotalStacks} stack traces, found {FunctionCount} unique functions",
                totalStacks, functionStats.Count);

            // Get profile interval
            double profileIntervalMs = GetProfileIntervalMs(traceLog, options.Verbose);

            return new AnalysisResult
            {
                CallTrees = callTrees,
                FunctionStats = functionStats,
                ProcessNames = processNames,
                TotalSamples = totalStacks,
                ProfileIntervalMs = profileIntervalMs
            };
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

    private void ProcessCallStack(
        TraceCallStack callStack,
        TraceLog traceLog,
        uint processId,
        Dictionary<uint, string> processNames,
        Dictionary<string, FunctionStats> functionStats,
        Dictionary<uint, CallTreeNode> callTrees)
    {
        var addresses = new List<(ulong address, string? functionName, string? moduleName)>();

        // Walk the call stack (leaf to root)
        var frame = callStack;
        while (frame != null)
        {
            if (frame.CodeAddress != null && frame.CodeAddress.Address != 0)
            {
                var (funcName, modName) = GetSymbolName(frame.CodeAddress, traceLog);
                addresses.Add((frame.CodeAddress.Address, funcName, modName));
            }
            frame = frame.Caller;
        }

        if (addresses.Count == 0)
            return;

        // Reverse to get root-to-leaf order
        addresses.Reverse();

        // Get or create root node for this process
        if (!callTrees.ContainsKey(processId))
        {
            callTrees[processId] = new CallTreeNode
            {
                FunctionKey = $"ROOT_{processId}",
                FunctionName = processNames.GetValueOrDefault(processId, $"PID {processId}")
            };
        }

        var rootNode = callTrees[processId];
        rootNode.InclusiveSamples++;

        // Build call tree path
        var currentNode = rootNode;
        for (int i = 0; i < addresses.Count; i++)
        {
            var (address, functionName, moduleName) = addresses[i];
            string functionKey = GetFunctionKey(address, processId);

            // Update function stats
            if (!functionStats.ContainsKey(functionKey))
            {
                functionStats[functionKey] = new FunctionStats
                {
                    Address = address,
                    ProcessId = processId,
                    FunctionName = functionName,
                    ModuleName = moduleName
                };
            }

            var stats = functionStats[functionKey];
            stats.InclusiveSamples++;

            // Exclusive: function is at the leaf
            if (i == addresses.Count - 1)
            {
                stats.ExclusiveSamples++;
            }

            // Build call tree
            if (!currentNode.Children.ContainsKey(functionKey))
            {
                currentNode.Children[functionKey] = new CallTreeNode
                {
                    FunctionKey = functionKey,
                    Address = address,
                    FunctionName = functionName,
                    ModuleName = moduleName,
                    Parent = currentNode
                };
            }

            var childNode = currentNode.Children[functionKey];
            childNode.InclusiveSamples++;
            if (i == addresses.Count - 1)
            {
                childNode.ExclusiveSamples++;
            }

            currentNode = childNode;
        }
    }

    private static string GetFunctionKey(ulong address, uint processId) =>
        $"{processId:X8}:{address:X16}";

    /// <summary>
    /// Gets function name and module from TraceCodeAddress.
    /// Uses not only Method.FullMethodName, but also reflection to access SymbolReader,
    /// as TraceEvent often stores symbols in SymbolReader rather than Method.
    /// Ported from original Analyzer.cs for comprehensive symbol resolution.
    /// </summary>
    private static (string? name, string? module) GetSymbolName(
        TraceCodeAddress ca,
        TraceLog? traceLog = null)
    {
        string? moduleName = null;
        string? methodName = null;

        try
        {
            moduleName = ca.ModuleFile?.Name;

            // 1. Try using Method.FullMethodName if available (fastest)
            if (ca.Method != null && !string.IsNullOrEmpty(ca.Method.FullMethodName))
            {
                methodName = ca.Method.FullMethodName;
                return (methodName, moduleName);
            }

            // 2. Fallback - use reflection to access SymbolReader through TraceLog
            // and try to resolve symbols directly
            if (string.IsNullOrEmpty(methodName) && traceLog != null)
            {
                try
                {
                    // Try to get SymbolReader via reflection
                    var traceLogType = traceLog.GetType();
                    var symbolReaderProp = traceLogType.GetProperty("SymbolReader",
                        System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

                    if (symbolReaderProp != null)
                    {
                        var symbolReader = symbolReaderProp.GetValue(traceLog);
                        if (symbolReader != null)
                        {
                            var symbolReaderType = symbolReader.GetType();

                            // Try to call symbol resolution methods
                            // Look for methods like GetSymbolName, GetFunctionName, ResolveSymbol, etc.
                            var methods = symbolReaderType.GetMethods(
                                System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

                            foreach (var method in methods)
                            {
                                // Look for methods that accept TraceCodeAddress or ulong (address)
                                var parameters = method.GetParameters();
                                if (parameters.Length == 1)
                                {
                                    try
                                    {
                                        object? result = null;
                                        if (parameters[0].ParameterType == typeof(TraceCodeAddress))
                                        {
                                            result = method.Invoke(symbolReader, new object[] { ca });
                                        }
                                        else if (parameters[0].ParameterType == typeof(ulong) || parameters[0].ParameterType == typeof(long))
                                        {
                                            result = method.Invoke(symbolReader, new object[] { ca.Address });
                                        }

                                        if (result != null)
                                        {
                                            var resultStr = result.ToString();
                                            if (!string.IsNullOrEmpty(resultStr) &&
                                                !resultStr.Contains("CodeAddress") &&
                                                !resultStr.Contains("<") &&
                                                resultStr.Length < 500) // Reasonable length for function name
                                            {
                                                methodName = resultStr;
                                                break;
                                            }
                                        }
                                    }
                                    catch
                                    {
                                        // Ignore errors from individual method calls
                                    }
                                }
                            }
                        }
                    }

                    // Alternative approach: try accessing CodeAddresses.m_symbolReader
                    if (string.IsNullOrEmpty(methodName))
                    {
                        var codeAddressesType = traceLog.CodeAddresses.GetType();
                        var symbolReaderField = codeAddressesType.GetField("m_symbolReader",
                            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);

                        if (symbolReaderField != null)
                        {
                            var symbolReader = symbolReaderField.GetValue(traceLog.CodeAddresses);
                            if (symbolReader != null)
                            {
                                var symbolReaderType = symbolReader.GetType();

                                // Try FindNameForAddress method
                                var findNameMethod = symbolReaderType.GetMethod("FindNameForAddress",
                                    System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance);

                                if (findNameMethod != null)
                                {
                                    var result = findNameMethod.Invoke(symbolReader, new object[] { ca.Address });
                                    if (result != null)
                                    {
                                        var resultStr = result.ToString();
                                        if (!string.IsNullOrEmpty(resultStr) && 
                                            resultStr != "0x" + ca.Address.ToString("X"))
                                        {
                                            methodName = resultStr;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                catch
                {
                    // Reflection failed, continue to fallback
                }
            }

            // 3. Final fallback: use address as hex string
            if (string.IsNullOrEmpty(methodName) && ca.Address != 0)
            {
                methodName = $"0x{ca.Address:X16}";
            }
        }
        catch
        {
            // Ignore all errors
        }

        return (methodName, moduleName);
    }

    private async Task LoadSymbolsForTraceAsync(TraceLog traceLog, AnalysisOptions options, CancellationToken cancellationToken)
    {
        try
        {
            var codeAddresses = traceLog.CodeAddresses;
            if (codeAddresses == null)
                return;

            var codeAddressesType = codeAddresses.GetType();
            const BindingFlags lookupFlags = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic;
            var lookupMethod = codeAddressesType.GetMethod(
                    "LookupSymbolsForModule",
                    lookupFlags,
                    binder: null,
                    types: new[] { typeof(string) },
                    modifiers: null)
                ?? codeAddressesType
                    .GetMethods(lookupFlags)
                    .FirstOrDefault(m => m.Name.Equals("LookupSymbolsForModule", StringComparison.Ordinal));

            if (lookupMethod == null)
            {
                var availableMethods = codeAddressesType
                    .GetMethods(lookupFlags)
                    .Select(m =>
                    {
                        var parameters = string.Join(", ", m.GetParameters().Select(p => p.ParameterType.Name));
                        return $"{m.Name}({parameters})";
                    })
                    .ToList();

                var diagnostics = new StringBuilder()
                    .AppendLine("LookupSymbolsForModule method not found; symbols may not be resolved.")
                    .AppendLine("Available methods on CodeAddresses:")
                    .Append(string.Join(Environment.NewLine, availableMethods.Select(m => $" - {m}")));

                _logger.LogWarning(diagnostics.ToString());
                return;
            }

            var lookupParameters = lookupMethod.GetParameters();
            _logger.LogInformation("Using LookupSymbolsForModule overload: LookupSymbolsForModule({Signature})",
                string.Join(", ", lookupParameters.Select(p => p.ParameterType.Name)));

            object? symbolReaderInstance = null;
            bool symbolReaderCreated = false;
            if (lookupParameters.Any(p => p.ParameterType.Name.Contains("SymbolReader", StringComparison.OrdinalIgnoreCase)))
            {
                var symbolReaderField = codeAddressesType.GetField("m_symbolReader", lookupFlags);
                symbolReaderInstance = symbolReaderField?.GetValue(codeAddresses);

                if (symbolReaderInstance == null)
                {
                    symbolReaderInstance = CreateSymbolReader();
                    symbolReaderCreated = symbolReaderInstance != null;
                }

                if (symbolReaderInstance == null)
                {
                    _logger.LogWarning("SymbolReader instance unavailable; skipping warm symbol loading.");
                    return;
                }
            }

            var moduleFileLookup = BuildModuleFileLookup(traceLog);
            var hotModules = GetHotModules(traceLog, options, moduleFileLookup);

            if (hotModules.Count == 0)
            {
                hotModules = BuildFallbackModuleList(traceLog, moduleFileLookup);
                if (hotModules.Count > 0 && options.Verbose)
                {
                    _logger.LogInformation("Falling back to top modules by usage because hot-module heuristic found none");
                }
            }

            if (hotModules.Count == 0)
            {
                _logger.LogInformation("No candidate modules found for symbol loading");
                return;
            }

            // Warm symbols using pdblister if configured
            if (_symbolWarmer != null)
            {
                _logger.LogInformation("Pdblister symbol warmer is available, starting pre-warming");
                try
                {
                    var modulePaths = new List<string>();
                    foreach (var module in hotModules)
                    {
                        var moduleFile = module.ModuleFile ?? ResolveModuleFile(module.ModuleName, moduleFileLookup);
                        if (moduleFile == null)
                            continue;

                        // Get full path using the same logic as symbol loading
                        string fullPath = module.ModuleName;
                        if (!string.IsNullOrEmpty(moduleFile.Name))
                        {
                            fullPath = moduleFile.Name;
                        }

                        // If Name is not a full path, try to get FilePath via reflection
                        if (!Path.IsPathRooted(fullPath))
                        {
                            try
                            {
                                var moduleFileType = moduleFile.GetType();
                                var propertyNames = new[] { "FilePath", "FullPath", "Path", "ImagePath" };
                                foreach (var propName in propertyNames)
                                {
                                    var filePathProp = moduleFileType.GetProperty(propName,
                                        System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                                    if (filePathProp != null)
                                    {
                                        var filePath = filePathProp.GetValue(moduleFile) as string;
                                        if (!string.IsNullOrEmpty(filePath) && Path.IsPathRooted(filePath) && File.Exists(filePath))
                                        {
                                            fullPath = filePath;
                                            break;
                                        }
                                    }
                                }

                                // If still not found, try to locate the file in standard directories
                                if (!Path.IsPathRooted(fullPath))
                                {
                                    var fileName = Path.GetFileName(fullPath);
                                    if (!string.IsNullOrEmpty(fileName))
                                    {
                                        var searchDirs = new[]
                                        {
                                            Environment.GetFolderPath(Environment.SpecialFolder.System),
                                            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"),
                                            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"),
                                            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                                        };

                                        foreach (var dir in searchDirs)
                                        {
                                            if (Directory.Exists(dir))
                                            {
                                                var candidatePath = Path.Combine(dir, fileName);
                                                if (File.Exists(candidatePath))
                                                {
                                                    fullPath = candidatePath;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            catch
                            {
                                // Ignore reflection errors
                            }
                        }

                        if (Path.IsPathRooted(fullPath) && File.Exists(fullPath))
                        {
                            modulePaths.Add(fullPath);
                        }
                    }

                    if (modulePaths.Count > 0)
                    {
                        _logger.LogInformation(
                            "Pre-warming symbols for {Count} modules using pdblister",
                            modulePaths.Count);
                        await _symbolWarmer.WarmSymbolsAsync(modulePaths, cancellationToken);
                        _logger.LogInformation("Pdblister pre-warming completed");
                    }
                    else
                    {
                        _logger.LogWarning("No valid module paths found for pdblister pre-warming (checked {TotalModules} modules)", hotModules.Count);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Failed to warm symbols with pdblister; continuing with normal symbol loading");
                }
            }
            else
            {
                _logger.LogInformation("Pdblister symbol warmer is not configured (WarmSymbolsWithPdblister=false or PdblisterPath not set)");
            }

            _logger.LogInformation(
                "Loading symbols for {ModuleCount} modules (timeout: {Timeout}s, max size: {MaxSize}MB)",
                hotModules.Count,
                options.TimeoutSeconds,
                options.MaxSymbolSizeMB);

            var symbolPath = Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH");
            double totalDownloadedMB = 0;
            int successCount = 0;
            int skippedCount = 0;
            var skipReasonCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            void RecordSkipReason(string? reason)
            {
                var key = string.IsNullOrWhiteSpace(reason) ? "Unknown" : reason.Trim();
                skipReasonCounts[key] = skipReasonCounts.TryGetValue(key, out var current)
                    ? current + 1
                    : 1;
            }

            foreach (var module in hotModules)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                if (options.MaxSymbolSizeMB.HasValue && totalDownloadedMB >= options.MaxSymbolSizeMB.Value)
                {
                    var reason = $"size limit reached ({totalDownloadedMB:F2}/{options.MaxSymbolSizeMB.Value:F2} MB)";
                    RecordSkipReason(reason);
                    var moduleFileForSkip = module.ModuleFile ?? ResolveModuleFile(module.ModuleName, moduleFileLookup);
                    var fullPathForSkip = moduleFileForSkip?.Name ?? module.ModuleName;
                    _logger.LogWarning(
                        "Skipping symbol load for {ModulePath}: {Reason}",
                        fullPathForSkip,
                        reason);
                    break;
                }

                try
                {
                    var moduleFile = module.ModuleFile ?? ResolveModuleFile(module.ModuleName, moduleFileLookup);
                    var displayName = module.ModuleName;
                    
                    // Try to get full path from TraceModuleFile
                    string fullPath = module.ModuleName;
                    if (moduleFile != null)
                    {
                        // Try Name property first (might be full path)
                        if (!string.IsNullOrEmpty(moduleFile.Name))
                        {
                            fullPath = moduleFile.Name;
                        }
                        
                        // If Name is not a full path, try to get FilePath via reflection
                        if (!Path.IsPathRooted(fullPath))
                        {
                            try
                            {
                                var moduleFileType = moduleFile.GetType();
                                // Try different property names that might contain full path
                                var propertyNames = new[] { "FilePath", "FullPath", "Path", "ImagePath" };
                                foreach (var propName in propertyNames)
                                {
                                    var filePathProp = moduleFileType.GetProperty(propName, 
                                        System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
                                    if (filePathProp != null)
                                    {
                                        var filePath = filePathProp.GetValue(moduleFile) as string;
                                        if (!string.IsNullOrEmpty(filePath) && Path.IsPathRooted(filePath) && File.Exists(filePath))
                                        {
                                            fullPath = filePath;
                                            break;
                                        }
                                    }
                                }
                                
                                // If still not found, try to locate the file in standard directories
                                if (!Path.IsPathRooted(fullPath))
                                {
                                    var fileName = Path.GetFileName(fullPath);
                                    if (!string.IsNullOrEmpty(fileName))
                                    {
                                        var searchDirs = new[]
                                        {
                                            Environment.GetFolderPath(Environment.SpecialFolder.System),
                                            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32"),
                                            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SysWOW64"),
                                            Environment.GetFolderPath(Environment.SpecialFolder.Windows)
                                        };
                                        
                                        foreach (var dir in searchDirs)
                                        {
                                            if (Directory.Exists(dir))
                                            {
                                                var candidatePath = Path.Combine(dir, fileName);
                                                if (File.Exists(candidatePath))
                                                {
                                                    fullPath = candidatePath;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            catch
                            {
                                // Ignore reflection errors
                            }
                        }
                    }

                    // Always log, not just in verbose mode
                    var methodSignature = lookupMethod != null 
                        ? string.Join(", ", lookupMethod.GetParameters().Select(p => p.ParameterType.Name))
                        : "unknown";
                    
                    if (module.Percent > 0)
                    {
                        _logger.LogInformation(
                            "Loading symbols for {ModulePath} ({Percent:F1}%) using LookupSymbolsForModule({MethodSignature})",
                            fullPath,
                            module.Percent,
                            methodSignature);
                    }
                    else
                    {
                        _logger.LogInformation(
                            "Loading symbols for {ModulePath} using LookupSymbolsForModule({MethodSignature})",
                            fullPath,
                            methodSignature);
                    }

                    var args = BuildLookupArguments(lookupParameters, displayName, moduleFile, symbolReaderInstance);
                    if (args == null)
                    {
                        skippedCount++;
                        RecordSkipReason("Unsupported LookupSymbolsForModule signature");
                        _logger.LogWarning(
                            "Skipping symbol load for {ModulePath}: unsupported LookupSymbolsForModule signature",
                            fullPath);
                        continue;
                    }

                    double initialSizeMB = GetSymbolCacheSizeMB(symbolPath);
                    double? remainingBudget = options.MaxSymbolSizeMB.HasValue
                        ? Math.Max(0, options.MaxSymbolSizeMB.Value - totalDownloadedMB)
                        : null;

                    using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
                    using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

                    var lookupTask = Task.Run(() =>
                    {
                        if (lookupMethod != null && args != null)
                        {
                            lookupMethod.Invoke(codeAddresses, args);
                        }
                    }, linkedCts.Token);

                    if (!WaitForSymbolLookup(
                            lookupTask,
                            initialSizeMB,
                            options.TimeoutSeconds,
                            remainingBudget,
                            symbolPath,
                            fullPath,
                            out var downloadedMB,
                            out var skipReason))
                    {
                        skippedCount++;
                        if (options.Verbose && skipReason != null)
                        {
                            _logger.LogWarning("Skipped {ModulePath}: {Reason}", fullPath, skipReason);
                        }
                        RecordSkipReason(skipReason);
                        continue;
                    }

                    lookupTask.GetAwaiter().GetResult();

                    totalDownloadedMB += downloadedMB;
                    successCount++;

                    if (options.Verbose && downloadedMB > 0.01)
                    {
                        _logger.LogInformation(
                            "✓ Symbols loaded for {ModulePath} ({Size:F2} MB, total: {Total:F2} MB)",
                            fullPath,
                            downloadedMB,
                            totalDownloadedMB);
                    }
                }
                catch (Exception ex)
                {
                    skippedCount++;
                    RecordSkipReason(ex.GetType().Name);
                    if (options.Verbose)
                    {
                        var moduleFileForError = module.ModuleFile ?? ResolveModuleFile(module.ModuleName, moduleFileLookup);
                        var fullPathForError = moduleFileForError?.Name ?? module.ModuleName;
                        _logger.LogWarning(ex, "Failed to load symbols for {ModulePath}", fullPathForError);
                    }
                }
            }

            if (skipReasonCounts.Count > 0)
            {
                var reasonsSummary = string.Join(
                    ", ",
                    skipReasonCounts.Select(kvp => $"{kvp.Key} x{kvp.Value}"));

                _logger.LogInformation("Symbol loading skip reasons: {Summary}", reasonsSummary);
            }

            _logger.LogInformation(
                "Symbol loading completed: {Success} succeeded, {Skipped} skipped, {Total:F2} MB downloaded",
                successCount,
                skippedCount,
                totalDownloadedMB);

            if (symbolReaderCreated && symbolReaderInstance is IDisposable disposable)
            {
                disposable.Dispose();
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error during symbol loading");
        }
    }

    private Dictionary<string, TraceModuleFile> BuildModuleFileLookup(TraceLog traceLog)
    {
        var lookup = new Dictionary<string, TraceModuleFile>(StringComparer.OrdinalIgnoreCase);
        foreach (var module in traceLog.ModuleFiles)
        {
            if (module?.Name == null)
            {
                continue;
            }

            var fileName = Path.GetFileName(module.Name);
            if (!string.IsNullOrEmpty(fileName))
            {
                lookup[fileName] = module;
            }

            var nameWithoutExtension = Path.GetFileNameWithoutExtension(module.Name);
            if (!string.IsNullOrEmpty(nameWithoutExtension))
            {
                lookup.TryAdd(nameWithoutExtension, module);
            }
        }

        return lookup;
    }

    private List<ModuleSymbolCandidate> GetHotModules(
        TraceLog traceLog,
        AnalysisOptions options,
        IReadOnlyDictionary<string, TraceModuleFile> moduleFileLookup)
    {
        var moduleMetrics = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        long analyzedStacks = 0;

        foreach (var callStack in traceLog.CallStacks)
        {
            if (callStack == null)
            {
                continue;
            }

            analyzedStacks++;
            if (analyzedStacks > MaxStacksForSymbolHeuristics)
            {
                break;
            }

            var modulesOnStack = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var frame = callStack;
            while (frame != null)
            {
                var moduleName = frame.CodeAddress?.ModuleFile?.Name;
                if (!string.IsNullOrEmpty(moduleName))
                {
                    var normalizedName = Path.GetFileNameWithoutExtension(moduleName);
                    if (!string.IsNullOrEmpty(normalizedName) && modulesOnStack.Add(normalizedName))
                    {
                        moduleMetrics[normalizedName] = moduleMetrics.TryGetValue(normalizedName, out var count)
                            ? count + 1
                            : 1;
                    }
                }

                frame = frame.Caller;
            }
        }

        if (analyzedStacks == 0 || moduleMetrics.Count == 0)
        {
            return new List<ModuleSymbolCandidate>();
        }

        var candidates = moduleMetrics
            .Select(kvp => new ModuleSymbolCandidate(
                kvp.Key,
                ResolveModuleFile(kvp.Key, moduleFileLookup),
                (kvp.Value * 100.0) / analyzedStacks))
            .Where(candidate => candidate.Percent >= HotModulePercentThreshold)
            .OrderByDescending(candidate => candidate.Percent)
            .ToList();

        if (options.Verbose)
        {
            _logger.LogInformation(
                "Warm symbol heuristic analyzed {StackCount} call stacks and found {ModuleCount} modules above {Threshold:F1}%",
                analyzedStacks,
                candidates.Count,
                HotModulePercentThreshold);
        }

        return candidates;
    }

    private static List<ModuleSymbolCandidate> BuildFallbackModuleList(
        TraceLog traceLog,
        IReadOnlyDictionary<string, TraceModuleFile> moduleFileLookup)
    {
        var moduleStats = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (var codeAddress in traceLog.CodeAddresses)
        {
            var moduleName = codeAddress?.ModuleFile?.Name;
            if (string.IsNullOrEmpty(moduleName))
            {
                continue;
            }

            moduleStats[moduleName] = moduleStats.TryGetValue(moduleName, out var current)
                ? current + 1
                : 1;
        }

        return moduleStats
            .OrderByDescending(kvp => kvp.Value)
            .Take(20)
            .Select(kvp => new ModuleSymbolCandidate(
                kvp.Key,
                ResolveModuleFile(kvp.Key, moduleFileLookup),
                Percent: 0))
            .ToList();
    }

    private static TraceModuleFile? ResolveModuleFile(
        string moduleName,
        IReadOnlyDictionary<string, TraceModuleFile> lookup)
    {
        if (lookup.TryGetValue(moduleName, out var directMatch))
        {
            return directMatch;
        }

        var fileName = Path.GetFileName(moduleName);
        if (!string.IsNullOrEmpty(fileName) && lookup.TryGetValue(fileName, out var byFileName))
        {
            return byFileName;
        }

        var withoutExtension = Path.GetFileNameWithoutExtension(moduleName);
        if (!string.IsNullOrEmpty(withoutExtension) && lookup.TryGetValue(withoutExtension, out var byShortName))
        {
            return byShortName;
        }

        return null;
    }

    private bool WaitForSymbolLookup(
        Task lookupTask,
        double initialSizeMB,
        int timeoutSeconds,
        double? remainingBudgetMB,
        string? symbolPath,
        string moduleName,
        out double downloadedMB,
        out string? skipReason)
    {
        skipReason = null;
        downloadedMB = 0;

        const double minProgressMB = 0.01;
        var timeout = TimeSpan.FromSeconds(Math.Max(1, timeoutSeconds));
        var startTime = DateTime.UtcNow;
        var lastProgressTime = DateTime.UtcNow;
        double lastSizeMB = initialSizeMB;

        while (!lookupTask.IsCompleted)
        {
            if (lookupTask.Wait(TimeSpan.FromSeconds(1)))
            {
                break;
            }

            var currentSize = GetSymbolCacheSizeMB(symbolPath);
            var loadedMB = Math.Max(0, currentSize - initialSizeMB);

            if (remainingBudgetMB.HasValue && loadedMB > remainingBudgetMB.Value)
            {
                skipReason = $"size {loadedMB:F2} MB exceeds remaining budget {remainingBudgetMB.Value:F2} MB";
                downloadedMB = loadedMB;
                return false;
            }

            if (currentSize - lastSizeMB >= minProgressMB)
            {
                lastSizeMB = currentSize;
                lastProgressTime = DateTime.UtcNow;
                continue;
            }

            if (DateTime.UtcNow - lastProgressTime >= timeout)
            {
                skipReason = $"no progress for {timeout.TotalSeconds:F0}s";
                downloadedMB = loadedMB;
                return false;
            }

            if (DateTime.UtcNow - startTime >= timeout * 3 && loadedMB < minProgressMB)
            {
                skipReason = $"no progress for {(DateTime.UtcNow - startTime).TotalSeconds:F0}s";
                downloadedMB = loadedMB;
                return false;
            }
        }

        if (lookupTask.IsCanceled)
        {
            skipReason = "symbol lookup cancelled";
            downloadedMB = Math.Max(0, GetSymbolCacheSizeMB(symbolPath) - initialSizeMB);
            return false;
        }

        downloadedMB = Math.Max(0, GetSymbolCacheSizeMB(symbolPath) - initialSizeMB);
        return true;
    }

    private double GetSymbolCacheSizeMB(string? symbolPath = null)
    {
        try
        {
            var cachePath = ResolveSymbolCachePath(symbolPath)
                ?? ResolveSymbolCachePath(Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH"));

            if (string.IsNullOrEmpty(cachePath) || !Directory.Exists(cachePath))
            {
                return 0;
            }

            long totalBytes = 0;
            foreach (var file in Directory.EnumerateFiles(cachePath, "*", SearchOption.AllDirectories))
            {
                try
                {
                    totalBytes += new FileInfo(file).Length;
                }
                catch
                {
                    // Ignore files that vanish mid-enumeration
                }
            }

            return totalBytes / (1024.0 * 1024.0);
        }
        catch
        {
            return 0;
        }
    }

    private static string? ResolveSymbolCachePath(string? symbolPath)
    {
        if (string.IsNullOrEmpty(symbolPath))
        {
            return null;
        }

        var segments = symbolPath.Split(';', StringSplitOptions.RemoveEmptyEntries);
        foreach (var segment in segments)
        {
            if (segment.StartsWith("srv*", StringComparison.OrdinalIgnoreCase))
            {
                var srvParts = segment.Split('*', StringSplitOptions.RemoveEmptyEntries);
                if (srvParts.Length >= 2)
                {
                    return srvParts[1];
                }
            }
            else if (Directory.Exists(segment))
            {
                return segment;
            }
        }

        return null;
    }

    private void ResolveFunctionNames(
        TraceLog traceLog,
        Dictionary<string, FunctionStats> functionStats,
        bool verbose)
    {
        try
        {
            var addressLookup = new Dictionary<ulong, TraceCodeAddress>();
            foreach (var codeAddr in traceLog.CodeAddresses)
            {
                if (codeAddr == null)
                {
                    continue;
                }

                if (!addressLookup.ContainsKey(codeAddr.Address))
                {
                    addressLookup[codeAddr.Address] = codeAddr;
                }
            }

            int resolved = 0;
            foreach (var stats in functionStats.Values)
            {
                if (!string.IsNullOrEmpty(stats.FunctionName))
                {
                    continue;
                }

                if (addressLookup.TryGetValue(stats.Address, out var codeAddr))
                {
                    var (name, module) = GetSymbolName(codeAddr, traceLog);
                    if (!string.IsNullOrEmpty(name))
                    {
                        stats.FunctionName = name;
                        resolved++;
                    }

                    if (string.IsNullOrEmpty(stats.ModuleName) && !string.IsNullOrEmpty(module))
                    {
                        stats.ModuleName = module;
                    }
                }
            }

            if (verbose)
            {
                _logger.LogInformation("Resolved {Resolved} function names after analysis", resolved);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to resolve function names post-analysis");
        }
    }

    private void UpdateCallTreeNames(
        Dictionary<uint, CallTreeNode> callTrees,
        Dictionary<string, FunctionStats> functionStats)
    {
        foreach (var root in callTrees.Values)
        {
            var stack = new Stack<CallTreeNode>();
            stack.Push(root);

            while (stack.Count > 0)
            {
                var node = stack.Pop();
                if (node.FunctionKey.StartsWith("ROOT_", StringComparison.Ordinal))
                {
                    foreach (var child in node.Children.Values)
                    {
                        stack.Push(child);
                    }
                    continue;
                }

                if (functionStats.TryGetValue(node.FunctionKey, out var stats))
                {
                    if (string.IsNullOrEmpty(node.FunctionName) && !string.IsNullOrEmpty(stats.FunctionName))
                    {
                        node.FunctionName = stats.FunctionName;
                    }

                    if (string.IsNullOrEmpty(node.ModuleName) && !string.IsNullOrEmpty(stats.ModuleName))
                    {
                        node.ModuleName = stats.ModuleName;
                    }
                }

                foreach (var child in node.Children.Values)
                {
                    stack.Push(child);
                }
            }
        }
    }

    private object?[]? BuildLookupArguments(
        ParameterInfo[] parameters,
        string moduleName,
        TraceModuleFile? moduleFile,
        object? symbolReaderInstance)
    {
        if (parameters.Length == 1)
        {
            var parameter = parameters[0];
            if (parameter.ParameterType == typeof(string))
            {
                return new object?[] { moduleName };
            }

            if (typeof(TraceModuleFile).IsAssignableFrom(parameter.ParameterType) && moduleFile != null)
            {
                return new object?[] { moduleFile };
            }
        }
        else if (parameters.Length == 2 && moduleFile != null && symbolReaderInstance != null)
        {
            if (parameters[0].ParameterType.IsInstanceOfType(symbolReaderInstance) &&
                typeof(TraceModuleFile).IsAssignableFrom(parameters[1].ParameterType))
            {
                return new[] { symbolReaderInstance, (object?)moduleFile };
            }
        }
        else if (parameters.Length == 3 && moduleFile != null && symbolReaderInstance != null)
        {
            if (parameters[0].ParameterType.IsInstanceOfType(symbolReaderInstance) &&
                typeof(TraceModuleFile).IsAssignableFrom(parameters[1].ParameterType) &&
                parameters[2].ParameterType == typeof(bool))
            {
                return new object?[] { symbolReaderInstance, moduleFile, false };
            }
        }

        return null;
    }

    private object? CreateSymbolReader()
    {
        try
        {
            var envSymbolPath = Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH") ?? string.Empty;
            var symbolReaderType = Type.GetType("Microsoft.Diagnostics.Symbols.SymbolReader, Microsoft.Diagnostics.Tracing.TraceEvent");

            if (symbolReaderType == null)
            {
                symbolReaderType = AppDomain.CurrentDomain
                    .GetAssemblies()
                    .Select(assembly =>
                    {
                        try
                        {
                            return assembly.GetType("Microsoft.Diagnostics.Symbols.SymbolReader");
                        }
                        catch
                        {
                            return null;
                        }
                    })
                    .FirstOrDefault(t => t != null);
            }

            if (symbolReaderType == null)
            {
                try
                {
                    var traceEventAssemblyPath = Path.Combine(
                        AppDomain.CurrentDomain.BaseDirectory,
                        "Microsoft.Diagnostics.Tracing.TraceEvent.dll");

                    if (File.Exists(traceEventAssemblyPath))
                    {
                        var traceEventAssembly = Assembly.LoadFrom(traceEventAssemblyPath);
                        symbolReaderType = traceEventAssembly.GetType("Microsoft.Diagnostics.Symbols.SymbolReader");
                    }
                }
                catch
                {
                    // Ignore load errors, we'll handle null type below
                }
            }

            if (symbolReaderType == null)
            {
                _logger.LogWarning("SymbolReader type not found; symbol loading may be degraded.");
                return null;
            }

            var logWriter = TextWriter.Null;

            object? TryCreateInstance(ConstructorInfo? ctor, object?[] args)
            {
                if (ctor == null)
                {
                    return null;
                }

                try
                {
                    return ctor.Invoke(args);
                }
                catch
                {
                    return null;
                }
            }

            var ctorWithPath = symbolReaderType.GetConstructor(new[] { typeof(TextWriter), typeof(string) });
            var instance = TryCreateInstance(ctorWithPath, new object?[] { logWriter, envSymbolPath });
            if (instance != null)
            {
                return instance;
            }

            var ctorWithHandler = symbolReaderType.GetConstructor(
                new[] { typeof(TextWriter), typeof(string), typeof(System.Net.Http.DelegatingHandler) });
            instance = TryCreateInstance(ctorWithHandler, new object?[] { logWriter, envSymbolPath, null });
            if (instance != null)
            {
                return instance;
            }

            var ctorWithWriterOnly = symbolReaderType.GetConstructor(new[] { typeof(TextWriter) });
            instance = TryCreateInstance(ctorWithWriterOnly, new object?[] { logWriter });
            if (instance != null)
            {
                var symbolPathProp = symbolReaderType.GetProperty(
                    "SymbolPath",
                    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance);
                symbolPathProp?.SetValue(instance, envSymbolPath);
                return instance;
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to create SymbolReader instance");
        }

        return null;
    }

    private void ConfigureSymbolPath(string? symbolPath, bool verbose)
    {
        // If no symbol path provided, use default with Microsoft symbol server
        if (string.IsNullOrEmpty(symbolPath))
        {
            // Create default symbol cache directory
            var defaultSymbolPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".symbols");

            Directory.CreateDirectory(defaultSymbolPath);

            symbolPath = $"SRV*{defaultSymbolPath}*https://msdl.microsoft.com/download/symbols";
            
            if (verbose)
            {
                _logger.LogInformation("Using default symbol path: {SymbolPath}", symbolPath);
            }
        }
        else if (Directory.Exists(symbolPath))
        {
            // If it's just a directory, add symbol server
            symbolPath = $"SRV*{symbolPath}*https://msdl.microsoft.com/download/symbols";
        }

        Environment.SetEnvironmentVariable("_NT_SYMBOL_PATH", symbolPath);
        Environment.SetEnvironmentVariable("_NT_ALT_SYMBOL_PATH", symbolPath);

        if (verbose)
        {
            _logger.LogInformation("Symbol path configured: {SymbolPath}", symbolPath);
        }
    }

    private double GetProfileIntervalMs(TraceLog traceLog, bool verbose)
    {
        try
        {
            // Try to get the sampling interval from trace properties
            // Windows Performance Recorder typically uses SampleProfileInterval
            
            // Method 1: Try to get from trace properties via reflection
            var traceLogType = traceLog.GetType();
            var propertiesProperty = traceLogType.GetProperty("Properties");
            
            if (propertiesProperty != null)
            {
                var properties = propertiesProperty.GetValue(traceLog);
                if (properties != null)
                {
                    var propertiesType = properties.GetType();
                    var indexer = propertiesType.GetProperty("Item", new[] { typeof(string) });
                    
                    if (indexer != null)
                    {
                        // Try to get SampleProfileInterval
                        var intervalValue = indexer.GetValue(properties, new object[] { "SampleProfileInterval" });
                        if (intervalValue != null && double.TryParse(intervalValue.ToString(), out double intervalMs))
                        {
                            if (intervalMs > 0)
                            {
                                if (verbose)
                                {
                                    _logger.LogInformation("Profile interval from trace properties: {Interval}ms", intervalMs);
                                }
                                return intervalMs;
                            }
                        }
                    }
                }
            }
            
            // Method 2: Calculate from event timestamps
            // Get a few sample events and calculate average interval
            var sampleTimestamps = new List<double>();
            foreach (var evt in traceLog.Events.Take(1000))
            {
                if (evt.EventName.Contains("Sample") || evt.EventName.Contains("Profile"))
                {
                    sampleTimestamps.Add(evt.TimeStampRelativeMSec);
                    if (sampleTimestamps.Count >= 100)
                        break;
                }
            }
            
            if (sampleTimestamps.Count >= 2)
            {
                var intervals = new List<double>();
                for (int i = 1; i < sampleTimestamps.Count; i++)
                {
                    var interval = sampleTimestamps[i] - sampleTimestamps[i - 1];
                    if (interval > 0 && interval < 100) // Reasonable interval (0-100ms)
                    {
                        intervals.Add(interval);
                    }
                }
                
                if (intervals.Count > 0)
                {
                    var avgInterval = intervals.Average();
                    if (verbose)
                    {
                        _logger.LogInformation("Calculated profile interval from events: {Interval}ms", avgInterval);
                    }
                    return avgInterval;
                }
            }
            
            // Default: Windows profiler typically uses 1ms interval
            if (verbose)
            {
                _logger.LogInformation("Using default profile interval: 1.0ms");
            }
            return 1.0;
        }
        catch (Exception ex)
        {
            if (verbose)
            {
                _logger.LogWarning(ex, "Failed to determine profile interval, using default 1ms");
            }
            return 1.0;
        }
    }

    private sealed record ModuleSymbolCandidate(string ModuleName, TraceModuleFile? ModuleFile, double Percent);
}
