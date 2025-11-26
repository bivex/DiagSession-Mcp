using DiagSessionMcp.Application.Common;
using DiagSessionMcp.Application.UseCases;
using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Infrastructure.Adapters;
using DiagSessionMcp.Infrastructure.Utilities;
using DiagSessionMcp.IntegrationTests.Logging;
using Microsoft.Extensions.Logging;
using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace DiagSessionMcp.IntegrationTests;

/// <summary>
/// Integration tests for disassemble_call_tree_address tool.
/// Tests the complete flow from call tree address to disassembly.
/// </summary>
public class DisassembleCallTreeAddressTests
{
    private readonly ITestOutputHelper _output;
    private readonly IDisassembler _disassembler;
    private readonly DisassembleAddressUseCase _useCase;

    public DisassembleCallTreeAddressTests(ITestOutputHelper output)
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
    public async Task DisassembleCallTreeAddress_WithNtdll_ShouldReturnValidInstructions()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Use a real address from call tree (e.g., 0x00007FF989EA5C1E from ntdll)
        // This is a common address in ntdll.dll for x64 Windows
        var address = "0x00007FF989EA5C1E";
        var moduleName = "ntdll.dll";

        // Act
        var markdownResult = await tool.DisassembleCallTreeAddress(
            address: address,
            module_name: moduleName,
            instruction_count: 10,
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
        Assert.Contains("ntdll.dll", markdownResult, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithJsonFormat_ShouldReturnValidJson()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Try multiple addresses to find one that works
        var addresses = new[] { "0x00007FF989EA5C1E", "0x00007FF989EA5C73", "0x00007FF989EA6089" };
        string? jsonResult = null;
        JsonDocument? jsonDoc = null;

        foreach (var addr in addresses)
        {
            try
            {
                // Act
                jsonResult = await tool.DisassembleCallTreeAddress(
                    address: addr,
                    module_name: "ntdll.dll",
                    instruction_count: 5,
                    output_format: "json",
                    cancellationToken: CancellationToken.None);

                jsonDoc = JsonDocument.Parse(jsonResult);
                var testRoot = jsonDoc.RootElement;
                var testInstructions = testRoot.GetProperty("instructions").EnumerateArray().ToList();
                
                if (testInstructions.Count > 0)
                {
                    _output.WriteLine($"Found valid address: {addr}");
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
        
        Assert.True(root.TryGetProperty("moduleName", out var moduleName), 
            "Response should have moduleName property");
        Assert.True(root.TryGetProperty("filePath", out var filePath), 
            "Response should have filePath property");
        Assert.True(root.TryGetProperty("startAddress", out var startAddress), 
            "Response should have startAddress property");
        Assert.True(root.TryGetProperty("architecture", out var architecture), 
            "Response should have architecture property");
        Assert.True(root.TryGetProperty("instructions", out var instructions), 
            "Response should have instructions array");
        Assert.True(root.TryGetProperty("correlationId", out var correlationId), 
            "Response should have correlationId property");
        
        // Verify module name
        Assert.Equal("ntdll.dll", moduleName.GetString(), StringComparer.OrdinalIgnoreCase);
        
        // Verify file path contains ntdll
        var filePathStr = filePath.GetString();
        Assert.NotNull(filePathStr);
        Assert.Contains("ntdll.dll", filePathStr, StringComparison.OrdinalIgnoreCase);
        
        // Verify instructions array structure
        var instructionsArray = instructions.EnumerateArray().ToList();
        Assert.True(instructionsArray.Count <= 5, "Should respect instruction count limit");
        
        foreach (var instruction in instructionsArray)
        {
            Assert.True(instruction.TryGetProperty("address", out var addr), 
                "Instruction should have address");
            Assert.True(instruction.TryGetProperty("bytes", out var bytes), 
                "Instruction should have bytes");
            Assert.True(instruction.TryGetProperty("mnemonic", out var mnemonic), 
                "Instruction should have mnemonic");
            Assert.True(instruction.TryGetProperty("fullInstruction", out var fullInstruction), 
                "Instruction should have fullInstruction");
            
            _output.WriteLine($"  Instruction: {fullInstruction.GetString()}");
        }
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithKernelbase_ShouldLocateAndDisassemble()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Use a common address in kernelbase.dll
        var address = "0x00007FFA00000000"; // Common base for kernelbase
        var moduleName = "kernelbase.dll";

        // Act
        var result = await tool.DisassembleCallTreeAddress(
            address: address,
            module_name: moduleName,
            instruction_count: 5,
            output_format: "json",
            cancellationToken: CancellationToken.None);

        // Assert
        Assert.NotNull(result);
        var jsonDoc = JsonDocument.Parse(result);
        var root = jsonDoc.RootElement;
        
        Assert.True(root.TryGetProperty("moduleName", out var moduleNameProp));
        Assert.Equal("kernelbase.dll", moduleNameProp.GetString(), StringComparer.OrdinalIgnoreCase);
        
        Assert.True(root.TryGetProperty("filePath", out var filePath));
        var filePathStr = filePath.GetString();
        Assert.NotNull(filePathStr);
        Assert.Contains("kernelbase.dll", filePathStr, StringComparison.OrdinalIgnoreCase);
        
        _output.WriteLine($"Located kernelbase.dll at: {filePathStr}");
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithInvalidModule_ShouldThrowException()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Act & Assert
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await tool.DisassembleCallTreeAddress(
                address: "0x00007FF989EA5C1E",
                module_name: "NonExistentModule.dll",
                instruction_count: 5,
                cancellationToken: CancellationToken.None);
        });
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithInvalidAddress_ShouldThrowException()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Act & Assert
        await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await tool.DisassembleCallTreeAddress(
                address: "invalid_address",
                module_name: "ntdll.dll",
                instruction_count: 5,
                cancellationToken: CancellationToken.None);
        });
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithFunctionName_ShouldThrowHelpfulException()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Act & Assert - should detect that it's a function name and provide helpful error
        var exception = await Assert.ThrowsAsync<ArgumentException>(async () =>
        {
            await tool.DisassembleCallTreeAddress(
                address: "CpupSyscallStub",
                module_name: "wow64cpu.dll",
                instruction_count: 5,
                cancellationToken: CancellationToken.None);
        });

        // Verify the error message is helpful
        Assert.Contains("function name", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("address", exception.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("CpupSyscallStub", exception.Message);
        
        _output.WriteLine($"Exception message: {exception.Message}");
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithCombinedFormat_ShouldReturnBoth()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // Act
        var combinedResult = await tool.DisassembleCallTreeAddress(
            address: "0x00007FF989EA5C1E",
            module_name: "ntdll.dll",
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
        
        // Verify JSON structure
        var jsonRoot = jsonElement;
        Assert.True(jsonRoot.TryGetProperty("moduleName", out var moduleName));
        Assert.Equal("ntdll.dll", moduleName.GetString(), StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ModuleLocator_ShouldFindNtdll()
    {
        // Arrange & Act
        var ntdllPath = ModuleLocator.LocateModule("ntdll.dll");

        // Assert
        Assert.NotNull(ntdllPath);
        Assert.True(File.Exists(ntdllPath), $"File should exist: {ntdllPath}");
        Assert.Contains("ntdll.dll", ntdllPath, StringComparison.OrdinalIgnoreCase);
        
        _output.WriteLine($"Found ntdll.dll at: {ntdllPath}");
    }

    [Fact]
    public void ModuleLocator_ShouldFindKernelbase()
    {
        // Arrange & Act
        var kernelbasePath = ModuleLocator.LocateModule("kernelbase.dll");

        // Assert
        Assert.NotNull(kernelbasePath);
        Assert.True(File.Exists(kernelbasePath), $"File should exist: {kernelbasePath}");
        Assert.Contains("kernelbase.dll", kernelbasePath, StringComparison.OrdinalIgnoreCase);
        
        _output.WriteLine($"Found kernelbase.dll at: {kernelbasePath}");
    }

    [Fact]
    public void ModuleLocator_WithModuleWithoutExtension_ShouldFindDll()
    {
        // Arrange & Act
        var ntdllPath = ModuleLocator.LocateModule("ntdll");

        // Assert
        Assert.NotNull(ntdllPath);
        Assert.True(File.Exists(ntdllPath));
        Assert.Contains("ntdll.dll", ntdllPath, StringComparison.OrdinalIgnoreCase);
        
        _output.WriteLine($"Found ntdll (without extension) at: {ntdllPath}");
    }

    [Fact]
    public void ModuleLocator_WithNonExistentModule_ShouldReturnNull()
    {
        // Arrange & Act
        var result = ModuleLocator.LocateModule("NonExistentModule12345.dll");

        // Assert
        Assert.Null(result);
    }

    [Fact]
    public void ModuleLocator_WithAdditionalSearchPaths_ShouldFindModule()
    {
        // Arrange
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);
        
        try
        {
            // Create a test module file
            var testModuleName = "TestModule.dll";
            var testModulePath = Path.Combine(tempDir, testModuleName);
            File.WriteAllText(testModulePath, "test"); // Just create a file

            // Act - search with additional path
            var result = ModuleLocator.LocateModule(testModuleName, new[] { tempDir });

            // Assert
            Assert.NotNull(result);
            Assert.Equal(testModulePath, result, StringComparer.OrdinalIgnoreCase);
            
            _output.WriteLine($"Found module in additional search path: {result}");
        }
        finally
        {
            // Cleanup
            try
            {
                Directory.Delete(tempDir, true);
            }
            catch
            {
                // Ignore cleanup errors
            }
        }
    }

    [Fact]
    public void ModuleLocator_WithPdbFile_ShouldFindModuleNearPdb()
    {
        // Arrange
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);
        
        try
        {
            // Create a test module and PDB file
            var moduleName = "TestApp.exe";
            var pdbName = "TestApp.pdb";
            var modulePath = Path.Combine(tempDir, moduleName);
            var pdbPath = Path.Combine(tempDir, pdbName);
            
            File.WriteAllText(modulePath, "test");
            File.WriteAllText(pdbPath, "test");

            // Act - search with directory containing PDB
            var result = ModuleLocator.LocateModule(moduleName, new[] { tempDir });

            // Assert
            Assert.NotNull(result);
            Assert.Equal(modulePath, result, StringComparer.OrdinalIgnoreCase);
            
            _output.WriteLine($"Found module near PDB file: {result}");
        }
        finally
        {
            // Cleanup
            try
            {
                Directory.Delete(tempDir, true);
            }
            catch
            {
                // Ignore cleanup errors
            }
        }
    }

    [Fact]
    public void PeFileParser_ShouldExtractImageBaseFromNtdll()
    {
        // Arrange
        var ntdllPath = ModuleLocator.LocateModule("ntdll.dll");
        if (ntdllPath == null || !File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var fileBytes = File.ReadAllBytes(ntdllPath);

        // Act
        var imageBase = PeFileParser.GetImageBase(fileBytes);

        // Assert
        Assert.NotNull(imageBase);
        Assert.True(imageBase.Value > 0);
        
        // ntdll.dll typically has ImageBase around 0x180000000 for x64
        // or 0x7FF900000000 for some Windows versions
        Assert.True(imageBase.Value >= 0x10000000, 
            $"ImageBase should be reasonable (got 0x{imageBase.Value:X16})");
        
        _output.WriteLine($"ntdll.dll ImageBase: 0x{imageBase.Value:X16}");
    }

    [Fact]
    public void PeFileParser_ShouldDetectArchitecture()
    {
        // Arrange
        var ntdllPath = ModuleLocator.LocateModule("ntdll.dll");
        if (ntdllPath == null || !File.Exists(ntdllPath))
        {
            _output.WriteLine("Skipping test - ntdll.dll not found");
            return;
        }

        var fileBytes = File.ReadAllBytes(ntdllPath);

        // Act
        var architecture = PeFileParser.GetArchitecture(fileBytes);

        // Assert
        Assert.NotNull(architecture);
        // On 64-bit Windows, ntdll.dll should be X64
        Assert.Equal("X64", architecture);
        
        _output.WriteLine($"ntdll.dll Architecture: {architecture}");
    }

    [Fact]
    public async Task DisassembleCallTreeAddress_WithRealCallTreeAddress_ShouldWork()
    {
        // Arrange
        var loggerFactory = LoggerFactory.Create(builder => 
        {
            builder.AddProvider(new XunitLoggerProvider(_output));
            builder.SetMinimumLevel(LogLevel.Information);
        });

        var tool = new DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool(
            _useCase,
            loggerFactory.CreateLogger<DiagSessionMcp.Mcp.Tools.DisassembleCallTreeAddressTool>());

        // This is a real address from the user's call tree example
        // Address: 0x00007FF989EA5C1E from ntdll.dll
        var address = "0x00007FF989EA5C1E";
        var moduleName = "ntdll.dll";

        // Act
        var result = await tool.DisassembleCallTreeAddress(
            address: address,
            module_name: moduleName,
            instruction_count: 10,
            output_format: "markdown",
            cancellationToken: CancellationToken.None);

        // Assert
        Assert.NotNull(result);
        Assert.NotEmpty(result);
        
        _output.WriteLine("Disassembly Result:");
        _output.WriteLine(result);
        
        // Verify it contains expected elements
        Assert.Contains("## Disassembly:", result);
        Assert.Contains("ntdll.dll", result, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("0x00007FF989EA5C1E", result, StringComparison.OrdinalIgnoreCase);
    }
}

