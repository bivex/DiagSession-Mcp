using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Application.DTOs;
using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Infrastructure.Adapters;
using DiagSessionMcp.IntegrationTests.Logging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Xunit;
using Xunit.Abstractions;
using System.Text.Json;

namespace DiagSessionMcp.IntegrationTests;

/// <summary>
/// Integration tests for DiagSession analysis using real .diagsession files.
/// Tests the complete flow from file extraction to call tree generation.
/// </summary>
public class DiagSessionAnalysisTests
{
    private readonly ITestOutputHelper _output;
    private readonly IEtlAnalyzer _etlAnalyzer;
    private readonly IDiagSessionExtractor _extractor;
    private readonly AnalyzeDiagSessionUseCase _useCase;

    public DiagSessionAnalysisTests(ITestOutputHelper output)
    {
        _output = output;
        
        // Setup real implementations with test logging
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var etlAnalyzer = new TraceEventEtlAnalyzer(
            loggerFactory.CreateLogger<TraceEventEtlAnalyzer>());
        var extractor = new DiagSessionArchiveExtractor();

        // Create configuration with default settings
        var configData = new Dictionary<string, string?>
        {
            ["DiagSessionMcp:SymbolPath"] = "SRV*C:\\Symbols*https://msdl.microsoft.com/download/symbols",
            ["DiagSessionMcp:SymbolLoadingTimeoutSeconds"] = "10",
            ["DiagSessionMcp:MaxSymbolDownloadSizeMB"] = "100"
        };
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(configData)
            .Build();

        _etlAnalyzer = etlAnalyzer;
        _extractor = extractor;
        _useCase = new AnalyzeDiagSessionUseCase(
            etlAnalyzer,
            extractor,
            loggerFactory.CreateLogger<AnalyzeDiagSessionUseCase>(),
            configuration);
    }

    [Fact]
    public async Task AnalyzeRealDiagSession_ShouldExtractAndAnalyze()
    {
        // Arrange
        var diagSessionPath = Path.Combine(
            Directory.GetCurrentDirectory(), 
            "..", "..", "..", "..", 
            "tests", "Report20251111-1209.diagsession");

        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine($"Test file not found at: {diagSessionPath}");
            diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        }

        Assert.True(File.Exists(diagSessionPath), 
            $"Test .diagsession file not found at: {diagSessionPath}");

        var request = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            MaxDepth = 5,
            TimeoutSeconds = 30,
            Verbose = true
        };

        var context = RequestContext.Create("test-user", "test-workspace");

        // Act
        var response = await _useCase.ExecuteAsync(request, context, CancellationToken.None);

        // Assert
        Assert.NotNull(response);
        Assert.NotEmpty(response.CallTrees);
        Assert.True(response.TotalSamples > 0, "Should have collected samples");
        Assert.True(response.ProfileIntervalMs > 0, "Should have valid profile interval");
        
        _output.WriteLine($"Analysis Results:");
        _output.WriteLine($"  Total Samples: {response.TotalSamples:N0}");
        _output.WriteLine($"  Profile Interval: {response.ProfileIntervalMs}ms");
        _output.WriteLine($"  Processes: {response.ProcessNames.Count}");
        _output.WriteLine($"  Call Trees: {response.CallTrees.Count}");
        
        foreach (var (pid, name) in response.ProcessNames.Take(5))
        {
            _output.WriteLine($"  - PID {pid}: {name}");
        }
    }

    [Fact]
    public async Task AnalyzeWithProcessFilter_ShouldReturnFilteredResults()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        // First, analyze without filter to find a process ID
        var initialRequest = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            MaxDepth = 1,
            TimeoutSeconds = 30
        };

        var initialResponse = await _useCase.ExecuteAsync(
            initialRequest, 
            RequestContext.Create(), 
            CancellationToken.None);

        var firstProcessId = initialResponse.ProcessNames.Keys.First();
        _output.WriteLine($"Testing with PID: {firstProcessId} ({initialResponse.ProcessNames[firstProcessId]})");

        // Act - Analyze with process filter
        var filteredRequest = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            ProcessId = firstProcessId,
            MaxDepth = 10,
            TimeoutSeconds = 30
        };

        var filteredResponse = await _useCase.ExecuteAsync(
            filteredRequest,
            RequestContext.Create(),
            CancellationToken.None);

        // Assert
        Assert.NotNull(filteredResponse);
        Assert.Single(filteredResponse.CallTrees);
        Assert.Contains(firstProcessId, filteredResponse.CallTrees.Keys);
        
        var callTree = filteredResponse.CallTrees[firstProcessId];
        Assert.True(callTree.InclusiveSamples > 0, "Root should have samples");
        
        _output.WriteLine($"Filtered Results for PID {firstProcessId}:");
        _output.WriteLine($"  Inclusive Samples: {callTree.InclusiveSamples:N0}");
        _output.WriteLine($"  Exclusive Samples: {callTree.ExclusiveSamples:N0}");
        _output.WriteLine($"  Children: {callTree.Children.Count}");
    }

    [Fact]
    public async Task AnalyzeCallTree_ShouldResolveFunctionNames()
    {
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";

        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var request = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            ProcessId = 4036,
            MaxDepth = 5,
            TimeoutSeconds = 15,
            Verbose = true
        };

        var response = await _useCase.ExecuteAsync(
            request,
            RequestContext.Create(),
            CancellationToken.None);

        Assert.NotNull(response);
        Assert.True(response.CallTrees.TryGetValue(4036u, out var callTree));

        var firstChild = callTree!.Children.FirstOrDefault();
        Assert.NotNull(firstChild);
        Assert.False(string.IsNullOrEmpty(firstChild!.FunctionName));
        Assert.False(firstChild.FunctionName!.StartsWith("0x", StringComparison.OrdinalIgnoreCase),
            "Function name should be resolved rather than raw address");
    }

    [Fact]
    public async Task AnalyzeCallTree_ShouldResolveNtdllSymbolsWithWarmLookup()
    {
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";

        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var request = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            ProcessId = 4036,
            MaxDepth = 8,
            TimeoutSeconds = 20,
            MaxSymbolSizeMB = 15,
            Verbose = true
        };

        var response = await _useCase.ExecuteAsync(
            request,
            RequestContext.Create(),
            CancellationToken.None);

        Assert.True(response.CallTrees.TryGetValue(4036u, out var callTree));
        Assert.NotNull(callTree);

        var ntdllNode = FindNode(callTree!, node =>
            node.ModuleName != null &&
            node.ModuleName.Contains("ntdll", StringComparison.OrdinalIgnoreCase));

        Assert.NotNull(ntdllNode);
        Assert.DoesNotContain("!0x", ntdllNode!.FunctionName, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AnalyzeWithDepthLimit_ShouldRespectMaxDepth()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var request = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            MaxDepth = 3,
            TimeoutSeconds = 30
        };

        // Act
        var response = await _useCase.ExecuteAsync(
            request,
            RequestContext.Create(),
            CancellationToken.None);

        // Assert
        Assert.NotNull(response);
        
        // Verify depth limit is respected
        foreach (var callTree in response.CallTrees.Values)
        {
            var maxDepth = GetMaxDepth(callTree);
            Assert.True(maxDepth <= 3, $"Call tree depth {maxDepth} exceeds limit of 3");
            _output.WriteLine($"Call tree max depth: {maxDepth}");
        }
    }

    [Fact]
    public async Task DiagSessionExtractor_ShouldExtractEtlFromArchive()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        // Act
        using var diagSessionStream = File.OpenRead(diagSessionPath);
        using var etlStream = await _extractor.ExtractEtlAsync(diagSessionStream, CancellationToken.None);

        // Assert
        Assert.NotNull(etlStream);
        Assert.True(etlStream.Length > 0, "ETL stream should not be empty");
        Assert.True(etlStream.CanRead, "ETL stream should be readable");
        
        _output.WriteLine($"Extracted ETL size: {etlStream.Length:N0} bytes");
    }

    [Fact]
    public void DiagSessionExtractor_ShouldValidateDiagSessionFormat()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        // Act
        using var stream = File.OpenRead(diagSessionPath);
        var isValid = _extractor.IsValidDiagSession(stream);

        // Assert
        Assert.True(isValid, "Should recognize valid .diagsession file");
    }

    [Fact]
    public async Task AnalyzeInterruptEstimator_PID4036_ShouldMatchExpectedCallTree()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var request = new AnalysisRequestDto
        {
            FilePath = diagSessionPath,
            ProcessId = 4036, // InterruptEstimator
            MaxDepth = 10,
            TimeoutSeconds = 10,
            MaxSymbolSizeMB = 10,
            Verbose = true
        };

        // Act
        var response = await _useCase.ExecuteAsync(
            request,
            RequestContext.Create(),
            CancellationToken.None);

        // Assert
        Assert.NotNull(response);
        Assert.Single(response.CallTrees);
        Assert.Contains(4036u, response.CallTrees.Keys);
        
        var callTree = response.CallTrees[4036];
        
        // Verify root node
        Assert.Equal("InterruptEstimator", response.ProcessNames[4036]);
        Assert.True(callTree.InclusiveSamples > 0, "Root should have inclusive samples");
        
        // Expected structure based on user's example:
        // InterruptEstimator (PID: 4036) - 246 samples, 100%
        _output.WriteLine($"Root: {callTree.FunctionName}");
        _output.WriteLine($"  Inclusive Samples: {callTree.InclusiveSamples}");
        _output.WriteLine($"  Exclusive Samples: {callTree.ExclusiveSamples}");
        _output.WriteLine($"  Inclusive %: {callTree.InclusivePercent:F2}%");
        _output.WriteLine($"  Children: {callTree.Children.Count}");
        
        // Verify we have the expected call tree structure
        Assert.True(callTree.Children.Count > 0, "Root should have children");
        
        // Look for ntdll in children
        var ntdllChild = callTree.Children.FirstOrDefault(c => 
            c.ModuleName?.Contains("ntdll", StringComparison.OrdinalIgnoreCase) == true);
        
        if (ntdllChild != null)
        {
            _output.WriteLine($"\nFound ntdll child:");
            _output.WriteLine($"  Module: {ntdllChild.ModuleName}");
            _output.WriteLine($"  Inclusive Samples: {ntdllChild.InclusiveSamples}");
            _output.WriteLine($"  Inclusive %: {ntdllChild.InclusivePercent:F2}%");
            
            // Verify ntdll has significant samples (should be ~72% based on example)
            Assert.True(ntdllChild.InclusiveSamples > callTree.InclusiveSamples * 0.5, 
                "ntdll should have significant portion of samples");
            
            // Look for BaseThreadInitThunk in ntdll's children
            if (ntdllChild.Children.Count > 0)
            {
                var baseThreadInit = ntdllChild.Children.FirstOrDefault(c =>
                    c.FunctionName?.Contains("BaseThreadInitThunk", StringComparison.OrdinalIgnoreCase) == true);
                
                if (baseThreadInit != null)
                {
                    _output.WriteLine($"\nFound BaseThreadInitThunk:");
                    _output.WriteLine($"  Function: {baseThreadInit.FunctionName}");
                    _output.WriteLine($"  Module: {baseThreadInit.ModuleName}");
                    _output.WriteLine($"  Inclusive Samples: {baseThreadInit.InclusiveSamples}");
                    
                    // Look for WorkloadThread
                    var workloadThread = baseThreadInit.Children.FirstOrDefault(c =>
                        c.FunctionName?.Contains("WorkloadThread", StringComparison.OrdinalIgnoreCase) == true);
                    
                    if (workloadThread != null)
                    {
                        _output.WriteLine($"\nFound WorkloadThread:");
                        _output.WriteLine($"  Function: {workloadThread.FunctionName}");
                        _output.WriteLine($"  Inclusive Samples: {workloadThread.InclusiveSamples}");
                        _output.WriteLine($"  Inclusive %: {workloadThread.InclusivePercent:F2}%");
                        
                        Assert.True(workloadThread.InclusiveSamples > 0, 
                            "WorkloadThread should have samples");
                    }
                }
            }
        }
        
        // Verify overall structure matches expectations
        // Note: When filtering by PID, the root shows ~246 samples
        Assert.True(callTree.InclusiveSamples >= 200, 
            $"Expected ~246 samples for PID 4036, got {callTree.InclusiveSamples}");
        
        // The percentage is relative to total samples in the trace, not just this process
        // So it will be less than 100% (246/29047 ≈ 0.85%)
        Assert.True(callTree.InclusivePercent > 0, "Should have non-zero percentage");
        Assert.True(callTree.InclusiveSamples > 0, "Should have samples");
        
        _output.WriteLine($"\nTest Summary:");
        _output.WriteLine($"  Process: {response.ProcessNames[4036]} (PID 4036)");
        _output.WriteLine($"  Total Samples in Process: {callTree.InclusiveSamples}");
        _output.WriteLine($"  Total Samples in Trace: {response.TotalSamples}");
        _output.WriteLine($"  Process % of Trace: {callTree.InclusivePercent:F2}%");
    }

    [Fact]
    public async Task AnalyzeCallTreeTool_ShouldReturnValidJson()
    {
        // Arrange
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        // Create the MCP tool directly
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var etlAnalyzer = new TraceEventEtlAnalyzer(
            loggerFactory.CreateLogger<TraceEventEtlAnalyzer>());
        var extractor = new DiagSessionArchiveExtractor();

        // Create configuration with default settings
        var configData = new Dictionary<string, string?>
        {
            ["DiagSessionMcp:SymbolPath"] = "SRV*C:\\Symbols*https://msdl.microsoft.com/download/symbols",
            ["DiagSessionMcp:SymbolLoadingTimeoutSeconds"] = "2",
            ["DiagSessionMcp:MaxSymbolDownloadSizeMB"] = "2"
        };
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(configData)
            .Build();

        var useCase = new AnalyzeDiagSessionUseCase(
            etlAnalyzer,
            extractor,
            loggerFactory.CreateLogger<AnalyzeDiagSessionUseCase>(),
            configuration);

        var tool = new DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool(
            useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool>());

        // Act - Call the tool like MCP would
        var jsonResult = await tool.AnalyzeCallTree(
            diagsession_path: diagSessionPath,
            max_depth: 5,
            process_id: 4036,
            symbol_path: null,
            timeout_seconds: 10,
            max_symbol_size_mb: 10,
            verbose: true,
            outputFormat: DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool.OutputFormat.Json,
            cancellationToken: CancellationToken.None);

        // Assert
        Assert.NotNull(jsonResult);
        Assert.NotEmpty(jsonResult);
        
        _output.WriteLine("JSON Response:");
        _output.WriteLine(jsonResult);
        
        // Verify it's valid JSON
        var jsonDoc = System.Text.Json.JsonDocument.Parse(jsonResult);
        Assert.NotNull(jsonDoc);
        
        // Verify expected structure
        var root = jsonDoc.RootElement;
        
        Assert.True(root.TryGetProperty("callTrees", out var callTrees), 
            "Response should have callTrees property");
        Assert.True(root.TryGetProperty("processNames", out var processNames), 
            "Response should have processNames property");
        Assert.True(root.TryGetProperty("totalSamples", out var totalSamples), 
            "Response should have totalSamples property");
        Assert.True(root.TryGetProperty("profileIntervalMs", out var profileInterval), 
            "Response should have profileIntervalMs property");
        Assert.True(root.TryGetProperty("correlationId", out var correlationId), 
            "Response should have correlationId property");
        
        // Verify call tree for PID 4036
        Assert.True(callTrees.TryGetProperty("4036", out var pid4036Tree), 
            "Should have call tree for PID 4036");
        
        Assert.True(pid4036Tree.TryGetProperty("functionName", out var funcName), 
            "Call tree should have functionName");
        Assert.True(pid4036Tree.TryGetProperty("inclusiveSamples", out var inclSamples), 
            "Call tree should have inclusiveSamples");
        Assert.True(pid4036Tree.TryGetProperty("exclusiveSamples", out var exclSamples), 
            "Call tree should have exclusiveSamples");
        Assert.True(pid4036Tree.TryGetProperty("inclusivePercent", out var inclPercent), 
            "Call tree should have inclusivePercent");
        Assert.True(pid4036Tree.TryGetProperty("children", out var children), 
            "Call tree should have children array");
        
        _output.WriteLine($"\nJSON Validation:");
        _output.WriteLine($"  Function Name: {funcName.GetString()}");
        _output.WriteLine($"  Inclusive Samples: {inclSamples.GetInt64()}");
        _output.WriteLine($"  Exclusive Samples: {exclSamples.GetInt64()}");
        _output.WriteLine($"  Inclusive %: {inclPercent.GetDouble():F2}%");
        _output.WriteLine($"  Children Count: {children.GetArrayLength()}");
        _output.WriteLine($"  Total Samples: {totalSamples.GetInt64()}");
        _output.WriteLine($"  Profile Interval: {profileInterval.GetDouble()}ms");
        
        // Verify values
        Assert.True(inclSamples.GetInt64() >= 200, "Should have ~246 samples");
        Assert.True(children.GetArrayLength() > 0, "Should have children");
        Assert.Equal("InterruptEstimator", funcName.GetString());
    }

    [Fact]
    public async Task AnalyzeCallTreeTool_ShouldReturnCombinedPayload()
    {
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var etlAnalyzer = new TraceEventEtlAnalyzer(
            loggerFactory.CreateLogger<TraceEventEtlAnalyzer>());
        var extractor = new DiagSessionArchiveExtractor();

        var configData = new Dictionary<string, string?>
        {
            ["DiagSessionMcp:SymbolPath"] = "SRV*C:\\Symbols*https://msdl.microsoft.com/download/symbols",
            ["DiagSessionMcp:SymbolLoadingTimeoutSeconds"] = "5",
            ["DiagSessionMcp:MaxSymbolDownloadSizeMB"] = "20"
        };
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(configData)
            .Build();

        var useCase = new AnalyzeDiagSessionUseCase(
            etlAnalyzer,
            extractor,
            loggerFactory.CreateLogger<AnalyzeDiagSessionUseCase>(),
            configuration);

        var tool = new DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool(
            useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool>());

        var payload = await tool.AnalyzeCallTree(
            diagsession_path: diagSessionPath,
            max_depth: 5,
            process_id: 4036,
            timeout_seconds: 10,
            max_symbol_size_mb: 10,
            verbose: false,
            outputFormat: DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool.OutputFormat.Combined,
            cancellationToken: CancellationToken.None);

        var document = JsonDocument.Parse(payload);
        var root = document.RootElement;

        Assert.True(root.TryGetProperty("json", out var jsonElement), "Combined payload should contain json property");
        Assert.True(root.TryGetProperty("markdown", out var markdownElement), "Combined payload should contain markdown property");

        var markdown = markdownElement.GetString();
        Assert.False(string.IsNullOrWhiteSpace(markdown));
        Assert.Contains("|Function Name|", markdown, StringComparison.Ordinal);
        Assert.Contains("InterruptEstimator", markdown, StringComparison.Ordinal);
        Assert.Contains("%", markdown, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AnalyzeCallTreeTool_DefaultFormat_ShouldReturnMarkdownTable()
    {
        var diagSessionPath = @"c:\Users\Admin\Desktop\Dev\DiagSession-Mcp\tests\Report20251111-1209.diagsession";
        
        if (!File.Exists(diagSessionPath))
        {
            _output.WriteLine("Skipping test - file not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var useCase = new AnalyzeDiagSessionUseCase(
            new TraceEventEtlAnalyzer(loggerFactory.CreateLogger<TraceEventEtlAnalyzer>()),
            new DiagSessionArchiveExtractor(),
            loggerFactory.CreateLogger<AnalyzeDiagSessionUseCase>(),
            new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DiagSessionMcp:SymbolPath"] = "SRV*C:\\Symbols*https://msdl.microsoft.com/download/symbols"
            }).Build());

        var tool = new DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool(
            useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.AnalyzeCallTreeTool>());

        var markdown = await tool.AnalyzeCallTree(
            diagsession_path: diagSessionPath,
            max_depth: 3,
            process_id: 4036,
            timeout_seconds: 5,
            cancellationToken: CancellationToken.None);

        Assert.Contains("|Function Name|Total CPU", markdown);
        Assert.Contains("InterruptEstimator", markdown);
        Assert.Contains("%", markdown);
        Assert.DoesNotContain("{", markdown); // ensure not JSON
    }

    private CallTreeDto? FindNode(CallTreeDto node, Func<CallTreeDto, bool> predicate)
    {
        if (predicate(node))
        {
            return node;
        }

        foreach (var child in node.Children)
        {
            var match = FindNode(child, predicate);
            if (match != null)
            {
                return match;
            }
        }

        return null;
    }

    private int GetMaxDepth(CallTreeDto node, int currentDepth = 0)
    {
        if (node.Children.Count == 0)
            return currentDepth;

        return node.Children.Max(child => GetMaxDepth(child, currentDepth + 1));
    }
}
