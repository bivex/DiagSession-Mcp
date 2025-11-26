namespace DiagSessionMcp.Infrastructure.Utilities;

/// <summary>
/// Utility for parsing PE (Portable Executable) file headers.
/// </summary>
public static class PeFileParser
{
    private const ushort IMAGE_FILE_MACHINE_I386 = 0x014C;
    private const ushort IMAGE_FILE_MACHINE_AMD64 = 0x8664;
    private const uint IMAGE_DOS_SIGNATURE = 0x5A4D; // "MZ"
    private const uint IMAGE_NT_SIGNATURE = 0x00004550; // "PE\0\0"

    /// <summary>
    /// Gets the ImageBase (preferred base address) from a PE file.
    /// </summary>
    /// <param name="fileBytes">PE file bytes.</param>
    /// <returns>ImageBase address, or null if parsing fails.</returns>
    public static ulong? GetImageBase(byte[] fileBytes)
    {
        if (fileBytes == null || fileBytes.Length < 64)
            return null;

        try
        {
            // Check DOS header
            if (BitConverter.ToUInt16(fileBytes, 0) != IMAGE_DOS_SIGNATURE)
                return null;

            // Get PE header offset
            var peOffset = BitConverter.ToInt32(fileBytes, 60);
            if (peOffset < 0 || peOffset + 24 >= fileBytes.Length)
                return null;

            // Check PE signature
            if (BitConverter.ToUInt32(fileBytes, peOffset) != IMAGE_NT_SIGNATURE)
                return null;

            // Read machine type
            var machine = BitConverter.ToUInt16(fileBytes, peOffset + 4);
            
            // Read ImageBase from Optional Header
            // Offset depends on architecture:
            // - PE32 (x86): OptionalHeader starts at peOffset + 24, ImageBase at offset +28 (4 bytes)
            // - PE32+ (x64): OptionalHeader starts at peOffset + 24, ImageBase at offset +24 (8 bytes)
            
            if (machine == IMAGE_FILE_MACHINE_AMD64)
            {
                // PE32+ (x64) - ImageBase is 8 bytes at offset 24 from OptionalHeader start
                var optionalHeaderOffset = peOffset + 24;
                if (optionalHeaderOffset + 32 >= fileBytes.Length)
                    return null;

                return BitConverter.ToUInt64(fileBytes, optionalHeaderOffset + 24);
            }
            else if (machine == IMAGE_FILE_MACHINE_I386)
            {
                // PE32 (x86) - ImageBase is 4 bytes at offset 28 from OptionalHeader start
                var optionalHeaderOffset = peOffset + 24;
                if (optionalHeaderOffset + 32 >= fileBytes.Length)
                    return null;

                return BitConverter.ToUInt32(fileBytes, optionalHeaderOffset + 28);
            }
        }
        catch
        {
            // Parsing failed
        }

        return null;
    }

    /// <summary>
    /// Gets the architecture from a PE file.
    /// </summary>
    /// <param name="fileBytes">PE file bytes.</param>
    /// <returns>Architecture string ("X64", "X86", or "Unknown").</returns>
    public static string GetArchitecture(byte[] fileBytes)
    {
        if (fileBytes == null || fileBytes.Length < 64)
            return "Unknown";

        try
        {
            // Check DOS header
            if (BitConverter.ToUInt16(fileBytes, 0) != IMAGE_DOS_SIGNATURE)
                return "Unknown";

            // Get PE header offset
            var peOffset = BitConverter.ToInt32(fileBytes, 60);
            if (peOffset < 0 || peOffset + 6 >= fileBytes.Length)
                return "Unknown";

            // Check PE signature
            if (BitConverter.ToUInt32(fileBytes, peOffset) != IMAGE_NT_SIGNATURE)
                return "Unknown";

            // Read machine type
            var machine = BitConverter.ToUInt16(fileBytes, peOffset + 4);
            
            if (machine == IMAGE_FILE_MACHINE_AMD64)
                return "X64";
            
            if (machine == IMAGE_FILE_MACHINE_I386)
                return "X86";
        }
        catch
        {
            // Parsing failed
        }

        return "Unknown";
    }
}

