using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Xunit.Abstractions;

namespace DiagSessionMcp.IntegrationTests.Logging;

/// <summary>
/// Minimal logger provider that forwards Microsoft.Extensions.Logging messages to xUnit output.
/// </summary>
internal sealed class XunitLoggerProvider : ILoggerProvider
{
    private readonly ITestOutputHelper _output;
    private readonly LogLevel _minLevel;
    private readonly ConcurrentDictionary<string, ILogger> _loggers = new();

    public XunitLoggerProvider(ITestOutputHelper output, LogLevel minLevel = LogLevel.Information)
    {
        _output = output;
        _minLevel = minLevel;
    }

    public ILogger CreateLogger(string categoryName) =>
        _loggers.GetOrAdd(categoryName, name => new XunitLogger(_output, name, _minLevel));

    public void Dispose() => _loggers.Clear();

    private sealed class XunitLogger : ILogger
    {
        private readonly ITestOutputHelper _output;
        private readonly string _categoryName;
        private readonly LogLevel _minLevel;

        public XunitLogger(ITestOutputHelper output, string categoryName, LogLevel minLevel)
        {
            _output = output;
            _categoryName = categoryName;
            _minLevel = minLevel;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= _minLevel;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            var message = formatter(state, exception);
            var logMessage = $"[{_categoryName}] {logLevel}: {message}";
            
            // Write to console immediately for real-time output
            Console.Out.WriteLine(logMessage);
            Console.Out.Flush();
            
            // Also write to xUnit output (buffered, but useful for test results)
            try
            {
                _output.WriteLine(logMessage);
            }
            catch
            {
                // Ignore if output is not available (e.g., test not running)
            }

            if (exception is not null)
            {
                var exceptionText = exception.ToString();
                Console.Out.WriteLine(exceptionText);
                Console.Out.Flush();
                try
                {
                    _output.WriteLine(exceptionText);
                }
                catch
                {
                    // Ignore
                }
            }
        }
    }

    private sealed class NullScope : IDisposable
    {
        public static NullScope Instance { get; } = new();
        public void Dispose()
        {
        }
    }
}

