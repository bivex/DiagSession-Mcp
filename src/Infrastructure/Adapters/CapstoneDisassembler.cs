namespace DiagSessionMcp.Infrastructure.Adapters;

using DiagSessionMcp.Domain.Interfaces;
using DiagSessionMcp.Domain.Models;
using DiagSessionMcp.Infrastructure.Utilities;
using Gee.External.Capstone;
using Gee.External.Capstone.X86;
using Microsoft.Extensions.Logging;
using System.Text;

/// <summary>
/// Adapter that wraps Capstone.NET for disassembling binary code.
/// Implements IDisassembler by encapsulating all Capstone API details.
/// </summary>
public sealed class CapstoneDisassembler : IDisassembler
{
    private readonly ILogger<CapstoneDisassembler> _logger;
    private const int MaxInstructionCount = 100;
    private const int DefaultInstructionCount = 10;

    public CapstoneDisassembler(ILogger<CapstoneDisassembler> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public Task<DisassemblyResult> DisassembleAsync(
        string filePath,
        ulong address,
        int instructionCount = DefaultInstructionCount,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(filePath);

        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException($"File not found: {filePath}", filePath);
        }

        if (instructionCount < 1 || instructionCount > MaxInstructionCount)
        {
            throw new ArgumentOutOfRangeException(
                nameof(instructionCount),
                $"Instruction count must be between 1 and {MaxInstructionCount}");
        }

        return DisassembleInternalAsync(filePath, address, instructionCount, cancellationToken);
    }

    private async Task<DisassemblyResult> DisassembleInternalAsync(
        string filePath,
        ulong address,
        int instructionCount,
        CancellationToken cancellationToken)
    {
        // Read the binary file
        byte[] fileBytes;
        try
        {
            fileBytes = await File.ReadAllBytesAsync(filePath, cancellationToken);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException($"Failed to read file: {ex.Message}", ex);
        }

        // Determine architecture and create disassembler
        var architecture = DetectArchitecture(fileBytes);
        if (architecture == Architecture.Unknown)
        {
            throw new InvalidOperationException(
                $"Unable to detect architecture for file: {filePath}. Only x86 and x64 are supported.");
        }

        // Convert virtual address to file offset
        // Try to get ImageBase from PE file first, then convert address
        var (fileOffset, baseAddress) = ConvertAddressToFileOffset(fileBytes, address, architecture);

        if (fileOffset < 0 || fileOffset >= fileBytes.Length)
        {
            throw new InvalidOperationException(
                $"Address 0x{address:X16} is outside the file bounds (file size: {fileBytes.Length} bytes)");
        }

        // Read bytes for disassembly (estimate: average instruction is ~3-5 bytes, but we'll read more)
        var bytesToRead = Math.Min(instructionCount * 15, fileBytes.Length - fileOffset);
        var codeBytes = new byte[bytesToRead];
        Array.Copy(fileBytes, fileOffset, codeBytes, 0, bytesToRead);

        // Disassemble using Capstone
        var instructions = await DisassembleBytesAsync(
            codeBytes,
            baseAddress + (ulong)fileOffset,
            architecture,
            instructionCount,
            cancellationToken);

        return new DisassemblyResult
        {
            FilePath = filePath,
            StartAddress = address,
            Instructions = instructions,
            Architecture = architecture.ToString(),
            Syntax = "Intel"
        };
    }

    private async Task<List<DisassembledInstruction>> DisassembleBytesAsync(
        byte[] codeBytes,
        ulong baseAddress,
        Architecture architecture,
        int maxInstructions,
        CancellationToken cancellationToken)
    {
        return await Task.Run(() =>
        {
            var instructions = new List<DisassembledInstruction>();

            try
            {
                using var disassembler = CreateDisassembler(architecture);
                disassembler.EnableInstructionDetails = true;
                disassembler.DisassembleSyntax = DisassembleSyntax.Intel;

                // Capstone.NET Disassemble takes long for address
                var addressLong = baseAddress > long.MaxValue ? long.MaxValue : (long)baseAddress;
                var disassembled = disassembler.Disassemble(codeBytes, addressLong);
                var count = 0;

                foreach (var instruction in disassembled)
                {
                    if (cancellationToken.IsCancellationRequested)
                        break;

                    if (count >= maxInstructions)
                        break;

                    var instructionBytes = instruction.Bytes;
                    var mnemonic = instruction.Mnemonic;
                    
                    // Extract operands from the full instruction text
                    // Capstone.NET provides the full instruction as a string
                    var instructionText = instruction.ToString();
                    var operands = string.Empty;
                    
                    // Try to extract operands from instruction text (format: "mnemonic operands")
                    if (!string.IsNullOrEmpty(instructionText) && instructionText.Contains(' '))
                    {
                        var parts = instructionText.Split(new[] { ' ' }, 2, StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length > 1)
                        {
                            operands = parts[1].Trim();
                        }
                    }
                    
                    // If instruction details are enabled, try to get detailed operands
                    // Note: This requires checking the actual Capstone.NET API structure
                    // For now, we'll use the text-based approach which should work

                    // Address is long in Capstone.NET, convert to ulong
                    var instructionAddress = instruction.Address >= 0 
                        ? (ulong)instruction.Address 
                        : 0;

                    instructions.Add(new DisassembledInstruction
                    {
                        Address = instructionAddress,
                        Bytes = instructionBytes,
                        Mnemonic = mnemonic,
                        Operands = operands
                    });

                    count++;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to disassemble code at address 0x{Address:X16}", baseAddress);
                throw new InvalidOperationException($"Disassembly failed: {ex.Message}", ex);
            }

            return instructions;
        }, cancellationToken);
    }

    private string FormatOperand(X86Operand operand)
    {
        switch (operand.Type)
        {
            case X86OperandType.Register:
                return operand.Register.Name;
            
            case X86OperandType.Immediate:
                return $"0x{operand.Immediate:X}";
            
            case X86OperandType.Memory:
                var mem = operand.Memory;
                var parts = new List<string>();
                
                if (mem.Base != null)
                    parts.Add(mem.Base.Name);
                
                if (mem.Index != null)
                {
                    var scale = mem.Scale > 1 ? $"*{mem.Scale}" : "";
                    parts.Add($"{mem.Index.Name}{scale}");
                }
                
                if (mem.Displacement != 0)
                {
                    var disp = mem.Displacement > 0 
                        ? $"+0x{mem.Displacement:X}" 
                        : $"-0x{Math.Abs(mem.Displacement):X}";
                    parts.Add(disp);
                }
                
                return $"[{string.Join("+", parts)}]";
            
            default:
                return operand.Type.ToString();
        }
    }

    private CapstoneX86Disassembler CreateDisassembler(Architecture architecture)
    {
        var mode = architecture == Architecture.X64
            ? X86DisassembleMode.Bit64
            : X86DisassembleMode.Bit32;

        // Use the static factory method from Gee.External.Capstone namespace
        return Gee.External.Capstone.CapstoneDisassembler.CreateX86Disassembler(mode);
    }

    private Architecture DetectArchitecture(byte[] fileBytes)
    {
        if (fileBytes.Length < 64)
            return Architecture.Unknown;

        // Check for PE signature
        if (fileBytes[0] == 0x4D && fileBytes[1] == 0x5A) // "MZ"
        {
            // Read PE header offset
            var peOffset = BitConverter.ToInt32(fileBytes, 60);
            if (peOffset < 0 || peOffset + 6 >= fileBytes.Length)
                return Architecture.Unknown;

            // Check PE signature
            if (fileBytes[peOffset] == 0x50 && fileBytes[peOffset + 1] == 0x45) // "PE"
            {
                // Read machine type (offset +4 from PE signature)
                var machineType = BitConverter.ToUInt16(fileBytes, peOffset + 4);
                
                // 0x8664 = IMAGE_FILE_MACHINE_AMD64
                if (machineType == 0x8664)
                    return Architecture.X64;
                
                // 0x14C = IMAGE_FILE_MACHINE_I386
                if (machineType == 0x14C)
                    return Architecture.X86;
            }
        }

        return Architecture.Unknown;
    }

    private (int fileOffset, ulong baseAddress) ConvertAddressToFileOffset(
        byte[] fileBytes,
        ulong virtualAddress,
        Architecture architecture)
    {
        // Try to get ImageBase from PE file
        var imageBase = PeFileParser.GetImageBase(fileBytes);
        
        if (imageBase.HasValue)
        {
            // Calculate RVA (Relative Virtual Address)
            var rva = virtualAddress - imageBase.Value;
            
            // For now, use RVA as file offset (this is a simplification)
            // In a full implementation, we'd need to parse section headers
            // to convert RVA to actual file offset
            if (rva >= 0 && rva < (ulong)fileBytes.Length)
            {
                _logger.LogDebug(
                    "Converted virtual address 0x{VA:X16} using ImageBase 0x{Base:X16} to RVA 0x{RVA:X16} (file offset: {Offset})",
                    virtualAddress, imageBase.Value, rva, rva);
                
                return ((int)rva, imageBase.Value);
            }
        }

        // Fallback: if address is small, treat as file offset
        if (virtualAddress < (ulong)fileBytes.Length)
        {
            return ((int)virtualAddress, 0);
        }

        // Try common base addresses as fallback
        var commonBases = new[] { 0x00400000UL, 0x140000000UL, 0x180000000UL, 0x7FF900000000UL };
        
        foreach (var baseAddr in commonBases)
        {
            if (virtualAddress >= baseAddr)
            {
                var offset = (long)(virtualAddress - baseAddr);
                if (offset >= 0 && offset < fileBytes.Length)
                {
                    _logger.LogDebug(
                        "Converted virtual address 0x{VA:X16} using common base 0x{Base:X16} to file offset {Offset}",
                        virtualAddress, baseAddr, offset);
                    
                    return ((int)offset, baseAddr);
                }
            }
        }

        // Last resort: assume it's a file offset if reasonable
        if (virtualAddress < 0x100000000UL && virtualAddress < (ulong)fileBytes.Length)
        {
            return ((int)virtualAddress, 0);
        }

        // If we can't determine, return the address as-is and let Capstone handle it
        _logger.LogWarning(
            "Could not convert virtual address 0x{VA:X16} to file offset. Using address as-is.",
            virtualAddress);
        
        return (0, virtualAddress);
    }

    private enum Architecture
    {
        Unknown,
        X86,
        X64
    }
}

