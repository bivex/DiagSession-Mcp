namespace DiagSessionMcp.Infrastructure.Services;

using Microsoft.Extensions.Logging;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

/// <summary>
/// Service for warming up symbols using pdblister.exe before symbol loading.
/// </summary>
public sealed class PdblisterSymbolWarmer
{
    private readonly ILogger<PdblisterSymbolWarmer> _logger;
    private readonly string? _pdblisterPath;
    private readonly int _workers;
    private readonly int _timeoutSeconds;
    private readonly string? _symbolPath;

    public PdblisterSymbolWarmer(
        ILogger<PdblisterSymbolWarmer> logger,
        string? pdblisterPath,
        int workers,
        int timeoutSeconds,
        string? symbolPath)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _pdblisterPath = pdblisterPath;
        _workers = workers;
        _timeoutSeconds = timeoutSeconds;
        _symbolPath = symbolPath;
    }

    /// <summary>
    /// Warms up symbols for the given module paths using pdblister.exe.
    /// </summary>
    public async Task WarmSymbolsAsync(
        IEnumerable<string> modulePaths,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(_pdblisterPath))
        {
            _logger.LogWarning("Pdblister path not configured; skipping symbol warm-up");
            return;
        }

        var resolvedPath = ResolvePdblisterPath(_pdblisterPath);
        if (string.IsNullOrEmpty(resolvedPath) || !File.Exists(resolvedPath))
        {
            _logger.LogWarning(
                "Pdblister not found at {Path}; skipping symbol warm-up",
                _pdblisterPath);
            return;
        }

        var moduleList = modulePaths.ToList();
        if (moduleList.Count == 0)
        {
            return;
        }

        _logger.LogInformation(
            "Warming symbols for {Count} modules using pdblister.exe (sequential, timeout: {Timeout}s)",
            moduleList.Count,
            _timeoutSeconds);

        // Warm modules sequentially (one at a time)
        int processed = 0;
        foreach (var modulePath in moduleList)
        {
            if (cancellationToken.IsCancellationRequested)
                break;

            processed++;
            _logger.LogInformation(
                "Warming symbols for module {Current}/{Total}: {ModulePath} using pdblister",
                processed,
                moduleList.Count,
                modulePath);
            
            await WarmSingleModuleAsync(resolvedPath, modulePath, null, cancellationToken);
        }
    }

    private async Task WarmSingleModuleAsync(
        string pdblisterPath,
        string modulePath,
        SemaphoreSlim? semaphore,
        CancellationToken cancellationToken)
    {
        if (semaphore != null)
        {
            await semaphore.WaitAsync(cancellationToken);
        }
        try
        {
            if (!File.Exists(modulePath))
            {
                _logger.LogDebug("Module file not found: {Path}", modulePath);
                return;
            }

            var symbolPath = _symbolPath ?? Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH") 
                ?? "SRV*C:\\Symbols*https://msdl.microsoft.com/download/symbols";

            var startInfo = new ProcessStartInfo
            {
                FileName = pdblisterPath,
                Arguments = $"download-single \"{symbolPath}\" \"{modulePath}\" human",
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };

            using var process = new Process { StartInfo = startInfo };
            using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(_timeoutSeconds));
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

            try
            {
                process.Start();
                var outputTask = process.StandardOutput.ReadToEndAsync();
                var errorTask = process.StandardError.ReadToEndAsync();

                await process.WaitForExitAsync(linkedCts.Token);

                var output = await outputTask;
                var error = await errorTask;

                if (process.ExitCode == 0)
                {
                    if (!string.IsNullOrWhiteSpace(output))
                    {
                        _logger.LogDebug("Pdblister output for {Module}: {Output}",
                            Path.GetFileName(modulePath),
                            output.Trim());
                    }
                }
                else
                {
                    _logger.LogDebug(
                        "Pdblister failed for {Module} (exit code {ExitCode}): {Error}",
                        Path.GetFileName(modulePath),
                        process.ExitCode,
                        error.Trim());
                }
            }
            catch (OperationCanceledException) when (timeoutCts.Token.IsCancellationRequested)
            {
                try
                {
                    process.Kill();
                }
                catch
                {
                    // Ignore kill errors
                }

                _logger.LogDebug(
                    "Pdblister timeout for {Module} after {Timeout}s",
                    Path.GetFileName(modulePath),
                    _timeoutSeconds);
            }
            catch (OperationCanceledException)
            {
                // Cancellation requested, ignore
            }
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Error warming symbols for {Module}", Path.GetFileName(modulePath));
        }
        finally
        {
            semaphore?.Release();
        }
    }

    private static string? ResolvePdblisterPath(string path)
    {
        if (Path.IsPathRooted(path) && File.Exists(path))
        {
            return path;
        }

        // Try relative to current directory
        var currentDir = Directory.GetCurrentDirectory();
        var relativePath = Path.Combine(currentDir, path);
        if (File.Exists(relativePath))
        {
            return Path.GetFullPath(relativePath);
        }

        // Try relative to executable directory
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath);
        if (!string.IsNullOrEmpty(exeDir))
        {
            relativePath = Path.Combine(exeDir, path);
            if (File.Exists(relativePath))
            {
                return Path.GetFullPath(relativePath);
            }
        }

        // Try in PATH
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            var pathEnv = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrEmpty(pathEnv))
            {
                var pathDirs = pathEnv.Split(Path.PathSeparator);
                foreach (var dir in pathDirs)
                {
                    var fullPath = Path.Combine(dir, Path.GetFileName(path));
                    if (File.Exists(fullPath))
                    {
                        return Path.GetFullPath(fullPath);
                    }
                }
            }
        }

        return null;
    }
}

