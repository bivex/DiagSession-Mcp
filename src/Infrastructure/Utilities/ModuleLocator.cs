namespace DiagSessionMcp.Infrastructure.Utilities;

/// <summary>
/// Utility for locating module files (DLL, EXE) in standard Windows directories,
/// near PDB files, and in additional search paths.
/// </summary>
public static class ModuleLocator
{
    /// <summary>
    /// Locates a module file by name in standard Windows directories, near PDB files, and additional paths.
    /// </summary>
    /// <param name="moduleName">Module name (e.g., "ntdll.dll", "kernelbase.dll", "interruptestimator.exe")</param>
    /// <param name="additionalSearchPaths">Additional directories to search (e.g., directory containing diagsession file).</param>
    /// <returns>Full path to the module file, or null if not found.</returns>
    public static string? LocateModule(string moduleName, IEnumerable<string>? additionalSearchPaths = null)
    {
        if (string.IsNullOrWhiteSpace(moduleName))
            return null;

        // Normalize module name
        var normalizedName = moduleName.Trim();
        if (!Path.HasExtension(normalizedName))
        {
            // Try common extensions
            var candidates = new[] { ".dll", ".exe", ".sys" };
            foreach (var ext in candidates)
            {
                var result = LocateModuleInternal(normalizedName + ext, additionalSearchPaths);
                if (result != null)
                    return result;
            }
        }
        else
        {
            return LocateModuleInternal(normalizedName, additionalSearchPaths);
        }

        return null;
    }

    private static string? LocateModuleInternal(string moduleName, IEnumerable<string>? additionalSearchPaths = null)
    {
        // If already a full path, check if it exists
        if (Path.IsPathRooted(moduleName) && File.Exists(moduleName))
        {
            return moduleName;
        }

        var fileName = Path.GetFileName(moduleName);
        if (string.IsNullOrEmpty(fileName))
            return null;

        // Search in standard directories
        var searchDirs = GetStandardSearchDirectories();

        // Add additional search paths
        if (additionalSearchPaths != null)
        {
            foreach (var path in additionalSearchPaths)
            {
                if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                {
                    searchDirs = searchDirs.Concat(new[] { path });
                }
            }
        }

        // Search in symbol paths (where PDB files might be)
        var symbolPaths = GetSymbolPaths();
        searchDirs = searchDirs.Concat(symbolPaths);

        // Search in each directory
        foreach (var dir in searchDirs)
        {
            if (!Directory.Exists(dir))
                continue;

            // Direct search
            var candidatePath = Path.Combine(dir, fileName);
            if (File.Exists(candidatePath))
            {
                return candidatePath;
            }

            // Search for PDB file and look for module in the same directory
            var moduleNameWithoutExt = Path.GetFileNameWithoutExtension(fileName);
            if (!string.IsNullOrEmpty(moduleNameWithoutExt))
            {
                var pdbPath = Path.Combine(dir, moduleNameWithoutExt + ".pdb");
                if (File.Exists(pdbPath))
                {
                    // Found PDB, check if module is in the same directory
                    var modulePath = Path.Combine(dir, fileName);
                    if (File.Exists(modulePath))
                    {
                        return modulePath;
                    }

                    // Check parent directory of PDB
                    var pdbDir = Path.GetDirectoryName(pdbPath);
                    if (!string.IsNullOrEmpty(pdbDir))
                    {
                        var parentModulePath = Path.Combine(pdbDir, fileName);
                        if (File.Exists(parentModulePath))
                        {
                            return parentModulePath;
                        }
                    }
                }
            }
        }

        // Recursive search in current directory and subdirectories (limited depth)
        var currentDir = Directory.GetCurrentDirectory();
        if (Directory.Exists(currentDir))
        {
            var found = SearchRecursively(currentDir, fileName, maxDepth: 3);
            if (found != null)
                return found;
        }

        // Recursive search in additional paths
        if (additionalSearchPaths != null)
        {
            foreach (var path in additionalSearchPaths)
            {
                if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                {
                    var found = SearchRecursively(path, fileName, maxDepth: 3);
                    if (found != null)
                        return found;
                }
            }
        }

        return null;
    }

    private static string? SearchRecursively(string directory, string fileName, int maxDepth, int currentDepth = 0)
    {
        if (currentDepth > maxDepth || !Directory.Exists(directory))
            return null;

        try
        {
            // Check current directory
            var candidatePath = Path.Combine(directory, fileName);
            if (File.Exists(candidatePath))
            {
                return candidatePath;
            }

            // Search subdirectories
            if (currentDepth < maxDepth)
            {
                foreach (var subDir in Directory.GetDirectories(directory))
                {
                    var found = SearchRecursively(subDir, fileName, maxDepth, currentDepth + 1);
                    if (found != null)
                        return found;
                }
            }
        }
        catch
        {
            // Ignore access errors
        }

        return null;
    }

    private static IEnumerable<string> GetSymbolPaths()
    {
        // Get paths from _NT_SYMBOL_PATH environment variable
        var symbolPath = Environment.GetEnvironmentVariable("_NT_SYMBOL_PATH");
        if (!string.IsNullOrWhiteSpace(symbolPath))
        {
            var parts = symbolPath.Split(';');
            foreach (var part in parts)
            {
                if (string.IsNullOrWhiteSpace(part))
                    continue;

                // Handle SRV* format: SRV*C:\Symbols*https://...
                if (part.StartsWith("srv*", StringComparison.OrdinalIgnoreCase))
                {
                    var srvParts = part.Split('*');
                    if (srvParts.Length >= 2 && !string.IsNullOrWhiteSpace(srvParts[1]))
                    {
                        var symbolDir = srvParts[1].Trim();
                        if (Directory.Exists(symbolDir))
                        {
                            yield return symbolDir;
                        }
                    }
                }
                else if (Directory.Exists(part))
                {
                    yield return part;
                }
            }
        }

        // Default symbol cache location
        var defaultCache = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SymbolCache");
        if (Directory.Exists(defaultCache))
        {
            yield return defaultCache;
        }
    }

    private static IEnumerable<string> GetStandardSearchDirectories()
    {
        // Current directory
        yield return Directory.GetCurrentDirectory();

        // Executable directory
        var exeDir = Path.GetDirectoryName(Environment.ProcessPath);
        if (!string.IsNullOrEmpty(exeDir))
            yield return exeDir;

        // System directories
        var systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(systemRoot))
        {
            yield return Path.Combine(systemRoot, "System32");
            yield return Path.Combine(systemRoot, "SysWOW64");
            yield return systemRoot;
        }

        // Program Files directories
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrEmpty(programFiles))
            yield return programFiles;

        var programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrEmpty(programFilesX86))
            yield return programFilesX86;
    }
}

