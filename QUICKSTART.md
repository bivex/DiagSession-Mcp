# DiagSession MCP Server - Quick Start Guide

## Running the Server

```bash
cd c:\Users\Admin\Desktop\Dev\DiagSession-Mcp
dotnet run --project DiagSession-Mcp.csproj
```

The server will start and listen for MCP requests via stdin/stdout.

## Testing with MCP Inspector

If you have the MCP Inspector tool, you can test the server:

```bash
# Install MCP Inspector (if not already installed)
npm install -g @modelcontextprotocol/inspector

# Run the inspector with your server
mcp-inspector dotnet run --project DiagSession-Mcp.csproj
```

## Manual Testing via JSON-RPC

You can also test by sending JSON-RPC messages directly:

### 1. List Available Tools

**Input (stdin):**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/list"
}
```

**Expected Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "tools": [
      {
        "name": "analyze_call_tree",
        "description": "Analyzes Windows ETL traces from .diagsession files...",
        "inputSchema": {
          "type": "object",
          "properties": {
            "diagsession_path": { "type": "string", ... },
            "max_depth": { "type": "integer", ... },
            ...
          }
        }
      }
    ]
  }
}
```

### 2. Invoke analyze_call_tree Tool

**Input (stdin):**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "analyze_call_tree",
    "arguments": {
      "diagsession_path": "C:\\path\\to\\your\\trace.diagsession",
      "max_depth": 5,
      "process_id": 4036
    }
  }
}
```

**Expected Response:**
```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {
    "content": [
      {
        "type": "text",
        "text": "{\"callTrees\": {...}, \"processNames\": {...}, ...}"
      }
    ]
  }
}
```

## Example: Analyzing a .diagsession File

### Prerequisites

1. Have a .diagsession file (from Windows Performance Recorder)
2. Optionally configure symbol path in `appsettings.json`

### Steps

1. **Start the server:**
   ```bash
   dotnet run --project DiagSession-Mcp.csproj
   ```

2. **Send analysis request** (via MCP client or direct JSON-RPC):
   ```json
   {
     "diagsession_path": "C:\\Traces\\myapp.diagsession",
     "max_depth": 10,
     "symbol_path": "srv*c:\\symbols*https://msdl.microsoft.com/download/symbols",
     "timeout_seconds": 30
   }
   ```

3. **Receive call tree response:**
   - Hierarchical call tree with CPU samples
   - Function names (if symbols loaded)
   - Module names
   - Inclusive/exclusive percentages
   - CPU time in milliseconds

## Configuration

Edit `appsettings.json` to customize:

```json
{
  "DiagSessionMcp": {
    "SymbolPath": "srv*c:\\symbols*https://msdl.microsoft.com/download/symbols",
    "DefaultTimeoutSeconds": 30,
    "MaxConcurrentAnalyses": 2
  }
}
```

## Troubleshooting

### Issue: "File not found"

**Error:**
```
FILE_NOT_FOUND: File not found: C:\path\to\file.diagsession
```

**Solution:** Verify the file path is correct and accessible.

### Issue: "Invalid .diagsession archive"

**Error:**
```
INTERNAL_ERROR: Invalid .diagsession archive format
```

**Solution:** Ensure the file is a valid .diagsession ZIP archive containing `sc.user_aux.etl`.

### Issue: Symbol loading timeout

**Error:**
```
TIMEOUT: Analysis was cancelled or timed out
```

**Solution:** 
- Increase `timeout_seconds` parameter
- Check symbol server connectivity
- Use local symbol cache

## Next Steps

1. **Integration with LLM**: Connect the MCP server to Claude or other LLM clients
2. **Custom Queries**: Use the call tree data for performance analysis
3. **Automation**: Build workflows that analyze traces automatically
