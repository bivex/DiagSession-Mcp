using System;
using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Infrastructure.Adapters;
using DiagSessionMcp.Infrastructure.Services;
using DiagSessionMcp.Mcp.Tools;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using ModelContextProtocol.Server;

// Configure application builder
var builder = Host.CreateApplicationBuilder(args);

// Find appsettings.json relative to the executable location
var exeLocation = AppDomain.CurrentDomain.BaseDirectory;
var appsettingsPath = Path.Combine(exeLocation, "appsettings.json");
if (File.Exists(appsettingsPath))
{
    builder.Configuration.AddJsonFile(appsettingsPath, optional: false, reloadOnChange: true);
    Console.Error.WriteLine($"[DEBUG] Loaded appsettings.json from: {appsettingsPath}");
}
else
{
    // Try parent directory (for development)
    var parentAppsettingsPath = Path.Combine(Directory.GetParent(exeLocation)?.FullName ?? exeLocation, "appsettings.json");
    if (File.Exists(parentAppsettingsPath))
    {
        builder.Configuration.AddJsonFile(parentAppsettingsPath, optional: false, reloadOnChange: true);
        Console.Error.WriteLine($"[DEBUG] Loaded appsettings.json from: {parentAppsettingsPath}");
    }
    else
    {
        Console.Error.WriteLine($"[WARNING] appsettings.json not found. Tried: {appsettingsPath}, {parentAppsettingsPath}");
    }
}

// Debug: Log configuration values
var configBasePath = builder.Configuration["DiagSessionMcp:WarmSymbolsWithPdblister"];
Console.Error.WriteLine($"[DEBUG] WarmSymbolsWithPdblister from config: '{configBasePath}'");
Console.Error.WriteLine($"[DEBUG] Current directory: {Directory.GetCurrentDirectory()}");
Console.Error.WriteLine($"[DEBUG] Executable directory: {exeLocation}");

// Clear all logging providers first to avoid duplicates from appsettings.json
// This must be done before any other logging configuration
builder.Logging.ClearProviders();

var logLevelSetting = builder.Configuration["DiagSessionMcp:LogLevel"];
if (!Enum.TryParse<LogLevel>(logLevelSetting, ignoreCase: true, out var configuredLevel))
{
    configuredLevel = LogLevel.Information;
}

builder.Logging.SetMinimumLevel(configuredLevel);

// Add console provider only once - this will write to stderr for MCP
// Use AddConsole with Simple formatter to avoid duplicate providers
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
    options.FormatterName = Microsoft.Extensions.Logging.Console.ConsoleFormatterNames.Simple;
});
// Configure SimpleConsole formatter options (this configures the formatter, not a new provider)
builder.Logging.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.TimestampFormat = "yyyy-MM-dd HH:mm:ss.fff ";
    options.UseUtcTimestamp = false;
    options.ColorBehavior = Microsoft.Extensions.Logging.Console.LoggerColorBehavior.Disabled;
});

// Register pdblister symbol warmer if enabled
var warmSymbolsValue = builder.Configuration["DiagSessionMcp:WarmSymbolsWithPdblister"];
var warmSymbols = bool.TryParse(warmSymbolsValue, out var ws) && ws;
PdblisterSymbolWarmer? symbolWarmer = null;
if (warmSymbols)
{
    var pdblisterPath = builder.Configuration["DiagSessionMcp:PdblisterPath"];
    var workersValue = builder.Configuration["DiagSessionMcp:PdblisterWorkers"];
    var workers = int.TryParse(workersValue, out var w) ? w : 8;
    var timeoutValue = builder.Configuration["DiagSessionMcp:PdblisterTimeoutSeconds"];
    var timeout = int.TryParse(timeoutValue, out var t) ? t : 120;
    var symbolPath = builder.Configuration["DiagSessionMcp:SymbolPath"];
    
    // Validate pdblister path
    if (string.IsNullOrWhiteSpace(pdblisterPath) || !File.Exists(pdblisterPath))
    {
        Console.Error.WriteLine($"[WARNING] PdblisterPath not found or invalid: {pdblisterPath ?? "(null)"}. Pdblister symbol warming will be disabled.");
    }
    else
    {
        // Create a logger factory that writes to stderr (MCP requirement)
        // Use the same logging configuration as the main application
        var loggerFactory = LoggerFactory.Create(b =>
        {
            b.AddConsole(options =>
            {
                options.LogToStandardErrorThreshold = LogLevel.Trace;
                options.FormatterName = Microsoft.Extensions.Logging.Console.ConsoleFormatterNames.Simple;
            });
            b.AddSimpleConsole(options =>
            {
                options.SingleLine = true;
                options.TimestampFormat = "yyyy-MM-dd HH:mm:ss.fff ";
                options.UseUtcTimestamp = false;
                options.ColorBehavior = Microsoft.Extensions.Logging.Console.LoggerColorBehavior.Disabled;
            });
        });
        symbolWarmer = new PdblisterSymbolWarmer(
            loggerFactory.CreateLogger<PdblisterSymbolWarmer>(),
            pdblisterPath,
            workers,
            timeout,
            symbolPath);
        Console.Error.WriteLine($"[INFO] Pdblister symbol warmer initialized: Path={pdblisterPath}, Workers={workers}, Timeout={timeout}s");
    }
}
else
{
    Console.Error.WriteLine($"[INFO] Pdblister symbol warming is disabled (WarmSymbolsWithPdblister={warmSymbolsValue})");
}

// Register domain services
builder.Services.AddSingleton<IEtlAnalyzer>(sp =>
{
    var logger = sp.GetRequiredService<ILogger<TraceEventEtlAnalyzer>>();
    return new TraceEventEtlAnalyzer(logger, symbolWarmer);
});
builder.Services.AddSingleton<IDiagSessionExtractor, DiagSessionArchiveExtractor>();
builder.Services.AddSingleton<IDisassembler, CapstoneDisassembler>();

// Register application services
builder.Services.AddScoped<AnalyzeDiagSessionUseCase>();
builder.Services.AddScoped<DisassembleAddressUseCase>();

// Configure MCP server
// Note: WithToolsFromAssembly() will automatically register AnalyzeCallTreeTool
// (it has [McpServerToolType] attribute), so we don't need to register it manually
builder.Services
    .AddMcpServer()
    .WithStdioServerTransport()
    .WithToolsFromAssembly();

// After MCP server registration, ensure we don't have duplicate console providers
// MCP SDK might add its own logging providers, so we need to clear and re-add ours
builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(configuredLevel);
// Use AddConsole with Simple formatter to avoid duplicate providers
builder.Logging.AddConsole(options =>
{
    options.LogToStandardErrorThreshold = LogLevel.Trace;
    options.FormatterName = Microsoft.Extensions.Logging.Console.ConsoleFormatterNames.Simple;
});
// Configure SimpleConsole formatter options
builder.Logging.AddSimpleConsole(options =>
{
    options.SingleLine = true;
    options.TimestampFormat = "yyyy-MM-dd HH:mm:ss.fff ";
    options.UseUtcTimestamp = false;
    options.ColorBehavior = Microsoft.Extensions.Logging.Console.LoggerColorBehavior.Disabled;
});

var host = builder.Build();

// Note: Logs are being duplicated, but this appears to be a client-side issue (cursor-vscode)
// or MCP SDK behavior, not our code. Diagnostic shows:
// - Only 1 logging provider registered (ConsoleLoggerProvider)
// - Only 1 MCP Server instance
// - MCP SDK logs are also duplicated

try
{
    await host.RunAsync();
}
catch (Exception ex)
{
    Console.Error.WriteLine($"Fatal error: {ex.Message}");
    Console.Error.WriteLine($"Stack trace: {ex.StackTrace}");
    Environment.Exit(1);
}
