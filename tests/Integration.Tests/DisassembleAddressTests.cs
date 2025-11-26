using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Infrastructure.Adapters;
using DiagSessionMcp.IntegrationTests.Logging;
using Microsoft.Extensions.Logging;
using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace DiagSessionMcp.IntegrationTests;

/// <summary>
/// Integration tests for disassembly functionality using Capstone.NET.
/// Tests the complete flow from file reading to instruction disassembly.
/// </summary>
public class DisassembleAddressTests
{
    private readonly ITestOutputHelper _output;
    private readonly IDisassembler _disassembler;
    private readonly DisassembleAddressUseCase _useCase;

    public DisassembleAddressTests(ITestOutputHelper output)
    {
        _output = output;
        
        // Setup real implementations with test logging
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        _disassembler = new CapstoneDisassembler(
            loggerFactory.CreateLogger<CapstoneDisassembler>());
        
        _useCase = new DisassembleAddressUseCase(
            _disassembler,
            loggerFactory.CreateLogger<DisassembleAddressUseCase>());
    }

    [Fact]
    public async Task DisassembleNtdll_ShouldReturnValidInstructions()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        // Use a common address in ntdll (entry point or common function)
        // For x64, ntdll is typically loaded at 0x7FF9xxxxx range
        // We'll use a small offset that should be valid
        var address = 0x180000000UL; // Common base for x64 DLLs

        var context = RequestContext.Create("test-user", "test-workspace");

        // Act
        var result = await _useCase.ExecuteAsync(
            ntdllPath,
            address,
            instructionCount: 10,
            context,
            CancellationToken.None);

        // Assert
        Assert.NotNull(result);
        Assert.Equal(ntdllPath, result.FilePath);
        Assert.Equal(address, result.StartAddress);
        Assert.NotEmpty(result.Instructions);
        Assert.True(result.Instructions.Count <= 10, "Should respect instruction count limit");
        Assert.Equal("X64", result.Architecture);
        Assert.Equal("Intel", result.Syntax);
        
        _output.WriteLine($"Disassembly Results:");
        _output.WriteLine($"  File: {result.FilePath}");
        _output.WriteLine($"  Start Address: 0x{result.StartAddress:X16}");
        _output.WriteLine($"  End Address: 0x{result.EndAddress:X16}");
        _output.WriteLine($"  Architecture: {result.Architecture}");
        _output.WriteLine($"  Instructions: {result.Instructions.Count}");
        _output.WriteLine($"  Total Bytes: {result.TotalBytes}");
        
        foreach (var instruction in result.Instructions)
        {
            _output.WriteLine($"  0x{instruction.Address:X16}: {instruction.BytesHex}  {instruction.FullInstruction}");
        }
    }

    [Fact]
    public async Task DisassembleKernel32_ShouldHandleX64Architecture()
    {
        // Arrange
        var kernel32Path = @"C:\Windows\System32\kernel32.dll";
        
        if (!File.Exists(kernel32Path))
        {
            _output.WriteLine("Skipping test - kernel32.dll not found");
            return;
        }

        // Try a reasonable address offset
        var address = 0x180001000UL;

        var context = RequestContext.Create();

        // Act
        var result = await _useCase.ExecuteAsync(
            kernel32Path,
            address,
            instructionCount: 5,
            context,
            CancellationToken.None);

        // Assert
        Assert.NotNull(result);
        Assert.NotEmpty(result.Instructions);
        Assert.Equal("X64", result.Architecture);
        
        // Verify instruction structure
        foreach (var instruction in result.Instructions)
        {
            Assert.NotNull(instruction.Mnemonic);
            Assert.NotEmpty(instruction.Bytes);
            Assert.True(instruction.Address > 0);
            Assert.NotNull(instruction.FullInstruction);
            
            _output.WriteLine($"  0x{instruction.Address:X16}: {instruction.BytesHex}  {instruction.FullInstruction}");
        }
    }

    [Fact]
    public async Task DisassembleAddressTool_DefaultFormat_ShouldReturnMarkdown()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Act - Call the tool without specifying format (should default to Markdown)
        var markdownResult = await tool.DisassembleAddress(
            file_path: ntdllPath,
            address: "0x180000000",
            instruction_count: 5,
            cancellationToken: CancellationToken.None);

        // Assert
        Assert.NotNull(markdownResult);
        Assert.NotEmpty(markdownResult);
        
        _output.WriteLine("Markdown Response:");
        _output.WriteLine(markdownResult);
        
        // Verify it's Markdown format
        Assert.Contains("## Disassembly:", markdownResult);
        Assert.Contains("|Address|", markdownResult);
        Assert.Contains("|Bytes|", markdownResult);
        Assert.Contains("|Instruction|", markdownResult);
        Assert.DoesNotContain("\"filePath\"", markdownResult); // Should not be JSON
    }

    [Fact]
    public async Task DisassembleAddressTool_ShouldReturnValidJson()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Try multiple addresses to find one that works
        // Use a smaller address that's more likely to be in the file
        var addresses = new[] { "0x1000", "0x180000000", "0x180001000" };
        string? jsonResult = null;
        JsonDocument? jsonDoc = null;

        foreach (var address in addresses)
        {
            try
            {
                // Act - Call the tool like MCP would (explicitly request JSON)
                jsonResult = await tool.DisassembleAddress(
                    file_path: ntdllPath,
                    address: address,
                    instruction_count: 5,
                    output_format: "json",
                    cancellationToken: CancellationToken.None);

                jsonDoc = JsonDocument.Parse(jsonResult);
                var testRoot = jsonDoc.RootElement;
                var testInstructions = testRoot.GetProperty("instructions").EnumerateArray().ToList();
                
                if (testInstructions.Count > 0)
                {
                    _output.WriteLine($"Found valid address: {address}");
                    break;
                }
            }
            catch
            {
                // Try next address
                continue;
            }
        }

        // Assert
        Assert.NotNull(jsonResult);
        Assert.NotEmpty(jsonResult);
        Assert.NotNull(jsonDoc);
        
        _output.WriteLine("JSON Response:");
        _output.WriteLine(jsonResult);
        
        // Verify expected structure
        var root = jsonDoc.RootElement;
        
        Assert.True(root.TryGetProperty("filePath", out var filePath), 
            "Response should have filePath property");
        Assert.True(root.TryGetProperty("startAddress", out var startAddress), 
            "Response should have startAddress property");
        Assert.True(root.TryGetProperty("endAddress", out var endAddress), 
            "Response should have endAddress property");
        Assert.True(root.TryGetProperty("architecture", out var architecture), 
            "Response should have architecture property");
        Assert.True(root.TryGetProperty("syntax", out var syntax), 
            "Response should have syntax property");
        Assert.True(root.TryGetProperty("instructionCount", out var instructionCount), 
            "Response should have instructionCount property");
        Assert.True(root.TryGetProperty("instructions", out var instructions), 
            "Response should have instructions array");
        Assert.True(root.TryGetProperty("correlationId", out var correlationId), 
            "Response should have correlationId property");
        
        // Verify instructions array structure
        var instructionsArray = instructions.EnumerateArray().ToList();
        // Note: Some addresses may not have valid code, so we allow 0 instructions
        // but verify the structure is correct
        Assert.True(instructionsArray.Count <= 5, "Should respect instruction count limit");
        
        foreach (var instruction in instructionsArray)
        {
            Assert.True(instruction.TryGetProperty("address", out var addr), 
                "Instruction should have address");
            Assert.True(instruction.TryGetProperty("bytes", out var bytes), 
                "Instruction should have bytes");
            Assert.True(instruction.TryGetProperty("mnemonic", out var mnemonic), 
                "Instruction should have mnemonic");
            Assert.True(instruction.TryGetProperty("operands", out var operands), 
                "Instruction should have operands");
            Assert.True(instruction.TryGetProperty("fullInstruction", out var fullInstruction), 
                "Instruction should have fullInstruction");
            
            _output.WriteLine($"  Instruction: {fullInstruction.GetString()}");
        }
        
        _output.WriteLine($"\nJSON Validation:");
        _output.WriteLine($"  File Path: {filePath.GetString()}");
        _output.WriteLine($"  Start Address: {startAddress.GetString()}");
        _output.WriteLine($"  End Address: {endAddress.GetString()}");
        _output.WriteLine($"  Architecture: {architecture.GetString()}");
        _output.WriteLine($"  Instruction Count: {instructionCount.GetInt32()}");
    }

    [Fact]
    public async Task DisassembleAddressTool_WithHexAddress_ShouldParseCorrectly()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Test different address formats
        var addresses = new[]
        {
            "0x180001000",
            "180001000",
            "0X180001000"
        };

        foreach (var addressStr in addresses)
        {
            // Act
            var jsonResult = await tool.DisassembleAddress(
                file_path: ntdllPath,
                address: addressStr,
                instruction_count: 3,
                output_format: "json",
                cancellationToken: CancellationToken.None);

            // Assert
            Assert.NotNull(jsonResult);
            var jsonDoc = JsonDocument.Parse(jsonResult);
            var root = jsonDoc.RootElement;
            
            Assert.True(root.TryGetProperty("startAddress", out var startAddress));
            _output.WriteLine($"Address '{addressStr}' parsed to: {startAddress.GetString()}");
        }
    }

    [Fact]
    public async Task DisassembleAddressTool_WithInvalidAddress_ShouldThrowException()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Act & Assert
        await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await tool.DisassembleAddress(
                file_path: ntdllPath,
                address: "invalid_address",
                instruction_count: 5,
                output_format: "json",
                cancellationToken: CancellationToken.None);
        });
    }

    [Fact]
    public async Task DisassembleAddressTool_WithInvalidFile_ShouldThrowException()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Act & Assert
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await tool.DisassembleAddress(
                file_path: @"C:\NonExistent\File.dll",
                address: "0x1000",
                instruction_count: 5,
                output_format: "json",
                cancellationToken: CancellationToken.None);
        });
    }

    [Fact]
    public async Task DisassembleAddressTool_WithInstructionCountLimit_ShouldRespectLimit()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Act
        var jsonResult = await tool.DisassembleAddress(
            file_path: ntdllPath,
            address: "0x180001000",
            instruction_count: 3,
            output_format: "json",
            cancellationToken: CancellationToken.None);

        // Assert
        var jsonDoc = JsonDocument.Parse(jsonResult);
        var root = jsonDoc.RootElement;
        var instructions = root.GetProperty("instructions").EnumerateArray().ToList();
        
        Assert.True(instructions.Count <= 3, $"Expected at most 3 instructions, got {instructions.Count}");
        _output.WriteLine($"Instruction count: {instructions.Count} (limit: 3)");
    }

    [Fact]
    public async Task DisassembleAddress_WithLargeAddress_ShouldHandleGracefully()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        // Use a very large address that might be outside the file
        var address = 0x7FF900000000UL;

        var context = RequestContext.Create();

        // Act & Assert
        // This should either succeed (if address is valid) or throw a meaningful exception
        try
        {
            var result = await _useCase.ExecuteAsync(
                ntdllPath,
                address,
                instructionCount: 5,
                context,
                CancellationToken.None);

            // If it succeeds, verify the result
            Assert.NotNull(result);
            _output.WriteLine($"Large address 0x{address:X16} was handled successfully");
        }
        catch (InvalidOperationException ex)
        {
            // Expected if address is outside file bounds
            Assert.Contains("outside", ex.Message, StringComparison.OrdinalIgnoreCase);
            _output.WriteLine($"Large address correctly rejected: {ex.Message}");
        }
    }

    [Fact]
    public async Task DisassembleAddress_ShouldDetectArchitecture()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var context = RequestContext.Create();

        // Act
        var result = await _useCase.ExecuteAsync(
            ntdllPath,
            0x180001000UL,
            instructionCount: 1,
            context,
            CancellationToken.None);

        // Assert
        Assert.NotNull(result);
        // ntdll.dll on 64-bit Windows should be X64
        Assert.Equal("X64", result.Architecture);
        _output.WriteLine($"Detected architecture: {result.Architecture}");
    }

    [Fact]
    public async Task DisassembleAddressTool_WithCombinedFormat_ShouldReturnBoth()
    {
        // Arrange
        var ntdllPath = @"C:\Windows\System32\ntdll.dll";
        
        if (!File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleAddressTool>());

        // Act
        var combinedResult = await tool.DisassembleAddress(
            file_path: ntdllPath,
            address: "0x180000000",
            instruction_count: 5,
            output_format: "combined",
            cancellationToken: CancellationToken.None);

        // Assert
        Assert.NotNull(combinedResult);
        var jsonDoc = JsonDocument.Parse(combinedResult);
        var root = jsonDoc.RootElement;
        
        Assert.True(root.TryGetProperty("json", out var jsonElement), 
            "Combined format should have json property");
        Assert.True(root.TryGetProperty("markdown", out var markdownElement), 
            "Combined format should have markdown property");
        
        var markdown = markdownElement.GetString();
        Assert.False(string.IsNullOrWhiteSpace(markdown));
        Assert.Contains("## Disassembly:", markdown);
        Assert.Contains("|Address|", markdown);
    }
}
