namespace DiagSessionMcp.Infrastructure.Adapters;

using DiagSessionMcp.Domain.Interfaces;
using System.IO.Compression;

/// <summary>
/// Extracts ETL files from .diagsession ZIP archives.
/// Implements in-memory extraction without temporary files.
/// </summary>
public sealed class DiagSessionArchiveExtractor : IDiagSessionExtractor
{
    private const string EtlFileName = "sc.user_aux.etl";

    public async Task<Stream> ExtractEtlAsync(
        Stream diagSessionStream,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(diagSessionStream);

        if (!diagSessionStream.CanRead)
            throw new ArgumentException("Stream must be readable", nameof(diagSessionStream));

        try
        {
            using var archive = new ZipArchive(diagSessionStream, ZipArchiveMode.Read, leaveOpen: true);
            
            // Find the ETL entry
            var etlEntry = archive.Entries.FirstOrDefault(e => 
                e.Name.Equals(EtlFileName, StringComparison.OrdinalIgnoreCase));

            if (etlEntry == null)
            {
                throw new InvalidOperationException(
                    $"ETL file '{EtlFileName}' not found in .diagsession archive. " +
                    $"Available entries: {string.Join(", ", archive.Entries.Select(e => e.Name))}");
            }

            // Extract to memory stream
            var memoryStream = new MemoryStream();
            await using (var entryStream = etlEntry.Open())
            {
                await entryStream.CopyToAsync(memoryStream, cancellationToken);
            }

            memoryStream.Position = 0;
            return memoryStream;
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidOperationException(
                "Invalid .diagsession archive format", ex);
        }
    }

    public bool IsValidDiagSession(Stream stream)
    {
        ArgumentNullException.ThrowIfNull(stream);

        if (!stream.CanRead || !stream.CanSeek)
            return false;

        var originalPosition = stream.Position;
        try
        {
            stream.Position = 0;
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: true);
            return archive.Entries.Any(e => 
                e.Name.Equals(EtlFileName, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
        finally
        {
            stream.Position = originalPosition;
        }
    }
}
