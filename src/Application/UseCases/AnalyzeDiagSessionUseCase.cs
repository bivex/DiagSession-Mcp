namespace DiagSessionMcp.Application.UseCases;

using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.DTOs;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Domain.Models;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

/// <summary>
/// Primary use case for analyzing .diagsession files.
/// Orchestrates extraction, analysis, and response mapping.
/// </summary>
public sealed class AnalyzeDiagSessionUseCase
{
    private readonly IEtlAnalyzer _etlAnalyzer;
    private readonly IDiagSessionExtractor _extractor;
    private readonly ILogger<AnalyzeDiagSessionUseCase> _logger;
    private readonly IConfiguration _configuration;

    public AnalyzeDiagSessionUseCase(
        IEtlAnalyzer etlAnalyzer,
        IDiagSessionExtractor extractor,
        ILogger<AnalyzeDiagSessionUseCase> logger,
        IConfiguration configuration)
    {
        _etlAnalyzer = etlAnalyzer ?? throw new ArgumentNullException(nameof(etlAnalyzer));
        _extractor = extractor ?? throw new ArgumentNullException(nameof(extractor));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
    }

    /// <summary>
    /// Executes the analysis use case.
    /// </summary>
    public async Task<AnalysisResponseDto> ExecuteAsync(
        AnalysisRequestDto request,
        RequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(context);

        _logger.LogInformation(
            "Starting analysis for file {FilePath} [CorrelationId: {CorrelationId}]",
            request.FilePath, context.CorrelationId);

        // Validate request
        var validationErrors = request.Validate().ToList();
        if (validationErrors.Any())
        {
            throw new ArgumentException(
                $"Invalid request: {string.Join(", ", validationErrors)}");
        }

        // Check file exists
        if (!File.Exists(request.FilePath))
        {
            throw new FileNotFoundException(
                $"File not found: {request.FilePath}", request.FilePath);
        }

        Stream etlStream;
        bool isDiagSession = request.FilePath.EndsWith(".diagsession", 
            StringComparison.OrdinalIgnoreCase);

        try
        {
            if (isDiagSession)
            {
                _logger.LogInformation(
                    "Extracting ETL from .diagsession archive [CorrelationId: {CorrelationId}]",
                    context.CorrelationId);

                await using var diagSessionStream = File.OpenRead(request.FilePath);
                etlStream = await _extractor.ExtractEtlAsync(
                    diagSessionStream, cancellationToken);
            }
            else
            {
                _logger.LogInformation(
                    "Opening ETL file directly [CorrelationId: {CorrelationId}]",
                    context.CorrelationId);

                etlStream = File.OpenRead(request.FilePath);
            }

            // Build analysis options from request with defaults from configuration
            var configSymbolPath = _configuration["DiagSessionMcp:SymbolPath"];
            var configTimeout = _configuration.GetValue<int?>("DiagSessionMcp:SymbolLoadingTimeoutSeconds") ?? 10;
            var configMaxSize = _configuration.GetValue<double?>("DiagSessionMcp:MaxSymbolDownloadSizeMB") ?? 100;

            var options = new AnalysisOptions
            {
                MaxDepth = request.MaxDepth,
                ProcessIdFilter = request.ProcessId,
                SymbolPath = request.SymbolPath ?? configSymbolPath,
                TimeoutSeconds = request.TimeoutSeconds > 0 ? request.TimeoutSeconds : configTimeout,
                MaxSymbolSizeMB = request.MaxSymbolSizeMB ?? configMaxSize,
                Verbose = request.Verbose
            };

            // Execute analysis
            _logger.LogInformation(
                "Starting ETL analysis [CorrelationId: {CorrelationId}]",
                context.CorrelationId);

            var result = await _etlAnalyzer.AnalyzeAsync(
                etlStream, options, cancellationToken);

            _logger.LogInformation(
                "Analysis completed. Total samples: {TotalSamples}, Processes: {ProcessCount} [CorrelationId: {CorrelationId}]",
                result.TotalSamples, result.CallTrees.Count, context.CorrelationId);

            // Map to response DTO
            var response = AnalysisResponseDto.FromDomain(
                result,
                context.CorrelationId,
                request.MaxDepth ?? int.MaxValue,
                topCount: 50,
                request.ProcessId);

            return response;
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning(
                "Analysis cancelled [CorrelationId: {CorrelationId}]",
                context.CorrelationId);
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "Analysis failed for file {FilePath} [CorrelationId: {CorrelationId}]",
                request.FilePath, context.CorrelationId);
            throw;
        }
    }
}
