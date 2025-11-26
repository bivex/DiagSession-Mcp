namespace DiagSessionMcp.Domain.Interfaces;

using DiagSessionMcp.Domain.Models;

/// <summary>
/// Core domain interface for analyzing ETL trace files.
/// Implementations must be stateless and thread-safe.
/// </summary>
public interface IEtlAnalyzer
{
    /// <summary>
    /// Analyzes an ETL trace stream and produces call tree and function statistics.
    /// </summary>
    /// <param name="etlStream">Stream containing ETL trace data</param>
    /// <param name="options">Analysis configuration options</param>
    /// <param name="cancellationToken">Cancellation token for long-running operations</param>
    /// <returns>Complete analysis result with call trees and statistics</returns>
    /// <exception cref="ArgumentNullException">If etlStream or options is null</exception>
    /// <exception cref="InvalidOperationException">If ETL data is corrupted or invalid</exception>
    /// <exception cref="OperationCanceledException">If operation is cancelled</exception>
    Task<AnalysisResult> AnalyzeAsync(
        Stream etlStream,
        AnalysisOptions options,
        CancellationToken cancellationToken);
}
