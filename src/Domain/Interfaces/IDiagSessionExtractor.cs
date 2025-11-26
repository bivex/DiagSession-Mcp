namespace DiagSessionMcp.Domain.Interfaces;

/// <summary>
/// Interface for extracting ETL files from .diagsession archive files.
/// Implementations should handle in-memory extraction without temp files.
/// </summary>
public interface IDiagSessionExtractor
{
    /// <summary>
    /// Extracts the sc.user_aux.etl file from a .diagsession archive.
    /// </summary>
    /// <param name="diagSessionStream">Stream containing .diagsession ZIP archive</param>
    /// <param name="cancellationToken">Cancellation token</param>
    /// <returns>Stream containing extracted ETL data</returns>
    /// <exception cref="ArgumentNullException">If diagSessionStream is null</exception>
    /// <exception cref="InvalidOperationException">If archive is invalid or ETL not found</exception>
    /// <exception cref="OperationCanceledException">If operation is cancelled</exception>
    Task<Stream> ExtractEtlAsync(
        Stream diagSessionStream,
        CancellationToken cancellationToken);

    /// <summary>
    /// Checks if a stream contains a valid .diagsession archive.
    /// </summary>
    /// <param name="stream">Stream to check</param>
    /// <returns>True if valid .diagsession archive, false otherwise</returns>
    bool IsValidDiagSession(Stream stream);
}
