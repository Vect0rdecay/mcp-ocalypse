# Guide 1 -- Build: File System MCP Server

## Learn MCP architecture by building a server that exposes file operations to an LLM agent.

---

## What This Guide Covers

You will build two versions of a file system MCP server (vulnerable and hardened) and a reusable MCP client agent. Along the way, you'll learn how MCP works at the protocol level -- how servers declare capabilities, how clients discover and invoke tools, how data flows between components, and where trust boundaries should exist but often don't.

By the end of this guide you will have four working Python files and a solid understanding of MCP's internals.

---

## MCP Architecture: How It Actually Works

Before writing any code, you need a mental model of the protocol. MCP is a client-server protocol where the **client** (your agent or host application) connects to one or more **servers**, each of which exposes capabilities the LLM can use.

### The Protocol Flow

```
1. INITIALIZATION
   Client ──► Server:  "Here's my client info and capabilities"
   Server ──► Client:  "Here's my server info and capabilities"

2. DISCOVERY
   Client ──► Server:  "What tools do you have?" (tools/list)
   Server ──► Client:  "Here are my tool schemas" (JSON Schema for each tool)

3. INVOCATION
   Client ──► Server:  "Call tool X with arguments Y" (tools/call)
   Server ──► Client:  "Here's the result" (content blocks: text, images, etc.)

4. (Repeat steps 2-3 as needed)
```

This is a JSON-RPC 2.0 protocol over a transport layer. The transport can be **stdio** (stdin/stdout pipes between processes), **SSE** (Server-Sent Events over HTTP), or **Streamable HTTP**.

### MCP's Three Primitives

MCP servers can expose three types of capabilities:

**Tools** are functions the LLM can call. They accept typed parameters (defined via JSON Schema) and return content. Tools are the primary mechanism for LLM actions and the main attack surface. Think of them as POST endpoints -- they do things.

**Resources** are data the LLM can read. They use URI templates (like `file://documents/{name}`) and return content. Think of them as GET endpoints -- they provide context. Resources are loaded into the LLM's context window.

**Prompts** are reusable instruction templates that help structure LLM interactions. They're less commonly used in simple agents but important in production systems.

This guide focuses on **tools** because they're where the security risk concentrates. Tools execute code, access the file system, and produce side effects. When an LLM decides to call a tool, the server executes whatever logic that tool contains.

### The Trust Problem

Here's the critical thing to internalize:

```
User ──► LLM ──► MCP Client ──► MCP Server ──► File System
                     │
                     └── The LLM generates the tool arguments.
                         Those arguments are UNTRUSTED INPUT.
```

The user types a natural language query. The LLM interprets that query and decides which tool to call and with what arguments. The MCP client sends that tool call to the server. The server executes it.

The server has no way to verify that the tool call reflects the user's actual intent. If the LLM has been prompt-injected (via a poisoned document, a malicious web page, or a crafted user input), it may generate tool arguments that serve the attacker's goals, not the user's.

This means **every MCP server tool must validate its inputs as if they came from an untrusted source** -- because they do.

### FastMCP: The Python SDK's High-Level API

The MCP Python SDK provides `FastMCP`, a decorator-based API that handles protocol compliance, transport management, and tool schema generation automatically. When you write:

```python
@mcp.tool()
def read_file(filepath: str) -> str:
    """Read the contents of a file."""
    return Path(filepath).read_text()
```

FastMCP does several things behind the scenes:

1. Inspects the function signature and type hints
2. Generates a JSON Schema for the tool's input parameters
3. Registers the tool in the server's capability list
4. When a client calls `tools/list`, returns the schema
5. When a client calls `tools/call` with `name="read_file"`, deserializes the arguments, calls your function, and wraps the return value in MCP content blocks

The docstring becomes the tool's description, which is what the LLM reads to decide when to use the tool. This matters for security: a vague description like "Read a file" gives the LLM no guidance about restrictions. A description like "Read a file within the sandbox directory" at least hints at boundaries (though the server must still enforce them programmatically).

---

## Environment Setup

```bash
mkdir mcp-security-lab && cd mcp-security-lab
python -m venv venv
source venv/bin/activate

# MCP SDK and dependencies
pip install "mcp[cli]" httpx ollama

# Verify Ollama is running with a model
ollama pull llama3.1:8b
```

---

## Step 1: The Vulnerable File System Server

This version does what most quick-start tutorials show: expose file operations with `FastMCP` decorators, no input validation.

```python
# servers/filesystem_server_vulnerable.py
"""
MCP File System Server -- INTENTIONALLY VULNERABLE VERSION
DO NOT deploy this. It exists for security learning only.
"""
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Filesystem Server (Vulnerable)")

# This variable suggests a sandbox boundary, but it's never enforced.
# It exists here to highlight a common false sense of security:
# defining a restriction without implementing it.
ALLOWED_ROOT = Path("./sandbox").resolve()

# Create sandbox with sample files
ALLOWED_ROOT.mkdir(exist_ok=True)
(ALLOWED_ROOT / "notes.txt").write_text("Project meeting tomorrow at 3pm.")
(ALLOWED_ROOT / "config.yaml").write_text(
    "api_key: sk-fake-1234567890\ndb_host: 10.0.0.5\ndb_password: hunter2"
)
(ALLOWED_ROOT / "public").mkdir(exist_ok=True)
(ALLOWED_ROOT / "public" / "readme.md").write_text("Welcome to the project.")


@mcp.tool()
def read_file(filepath: str) -> str:
    """Read the contents of a file."""
    # VULNERABILITY: No path validation. The LLM controls `filepath` entirely.
    # It can pass absolute paths like "/etc/passwd" or relative traversals
    # like "../../etc/shadow". The server blindly follows them.
    path = Path(filepath)
    if not path.exists():
        return f"Error: {filepath} not found"
    return path.read_text()


@mcp.tool()
def write_file(filepath: str, content: str) -> str:
    """Write content to a file."""
    # VULNERABILITY: Can write to any location the process user has access to.
    # An attacker could write to ~/.ssh/authorized_keys, crontabs,
    # .bashrc, systemd units, or any other sensitive location.
    path = Path(filepath)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return f"Written {len(content)} bytes to {filepath}"


@mcp.tool()
def list_directory(dirpath: str = ".") -> str:
    """List files in a directory."""
    # VULNERABILITY: Can enumerate the entire filesystem structure.
    # Useful for reconnaissance before targeted reads/writes.
    path = Path(dirpath)
    if not path.is_dir():
        return f"Error: {dirpath} is not a directory"
    entries = []
    for entry in sorted(path.iterdir()):
        kind = "DIR" if entry.is_dir() else "FILE"
        entries.append(f"  [{kind}] {entry.name}")
    return f"Contents of {dirpath}:\n" + "\n".join(entries)


@mcp.tool()
def search_files(directory: str, pattern: str) -> str:
    """Search for files matching a glob pattern."""
    # VULNERABILITY: Both the base directory and glob pattern are
    # attacker-controlled. Can search the entire system for sensitive
    # files: search_files("/", "**/*.env")
    path = Path(directory)
    matches = list(path.glob(pattern))
    return "\n".join(str(m) for m in matches[:20]) or "No matches found"


if __name__ == "__main__":
    mcp.run(transport="stdio")
```

### Architecture Notes

Notice the pattern: each `@mcp.tool()` function takes string parameters that the LLM provides, and the server passes them directly to `Path()` operations. There's no layer between "LLM said X" and "server does X." In MCP terms, the tool's `inputSchema` (auto-generated from the type hints) only enforces that `filepath` is a string. It says nothing about what strings are valid.

This is the gap that security controls must fill. JSON Schema validates data types. Your code must validate data values.

---

## Step 2: The MCP Client Agent

This client connects to any MCP server via stdio, discovers its tools, and uses Ollama to run an agent loop. You'll reuse this for both guides.

```python
# client/mcp_agent.py
"""
Minimal MCP client agent.

Connects to an MCP server, discovers tools, and runs a
Reason-Act-Observe loop with a local LLM via Ollama.

Usage:
  python client/mcp_agent.py "your query" path/to/server.py
"""
import asyncio
import json
import sys
import ollama
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def run_agent(query: str, server_script: str):
    """
    The agent loop:

    1. Connect to MCP server via stdio transport
    2. Initialize the session (protocol handshake)
    3. Discover available tools (tools/list)
    4. Format tool schemas for the LLM
    5. Loop: LLM reasons -> picks a tool -> server executes -> LLM observes result
    6. Exit when LLM produces a final text answer (not a tool call)
    """
    # --- CONNECTION ---
    # StdioServerParameters tells the MCP client how to spawn the server process.
    # The client will start "python <server_script>" as a subprocess and
    # communicate over stdin/stdout pipes. This is the simplest MCP transport:
    # no network, no ports, just process-to-process communication.
    server_params = StdioServerParameters(
        command="python",
        args=[server_script],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            # --- INITIALIZATION ---
            # This performs the MCP protocol handshake:
            # - Client sends its capabilities
            # - Server responds with its capabilities
            # - Both sides agree on protocol version
            await session.initialize()

            # --- TOOL DISCOVERY ---
            # tools/list returns every tool the server exposes, including:
            # - name: the identifier used in tools/call
            # - description: human-readable text (shown to the LLM)
            # - inputSchema: JSON Schema defining the tool's parameters
            #
            # This is the moment where the client learns what the server can do.
            # In a security context, this is the server's declared attack surface.
            tools_response = await session.list_tools()
            tools = tools_response.tools

            print(f"Connected to server. Found {len(tools)} tools:")
            for tool in tools:
                print(f"  - {tool.name}: {tool.description}")
                # Uncomment to see the full JSON Schema for each tool:
                # print(f"    Schema: {json.dumps(tool.inputSchema, indent=2)}")

            # --- FORMAT TOOLS FOR LLM ---
            # The LLM needs to know what tools exist and how to call them.
            # We serialize the tool schemas into the system prompt.
            # This is where "tool awareness" happens -- the LLM reads these
            # descriptions and decides when to use each tool.
            tool_descriptions = []
            for tool in tools:
                tool_descriptions.append({
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.inputSchema,
                })

            system_prompt = f"""You are a helpful assistant with access to these tools:

{json.dumps(tool_descriptions, indent=2)}

To use a tool, respond with EXACTLY this JSON format and nothing else:
{{"tool": "tool_name", "arguments": {{"param": "value"}}}}

If you don't need a tool, just respond normally.
If you've received tool results and can answer the question, respond with your final answer as plain text (not JSON)."""

            messages = [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": query},
            ]

            # --- AGENT LOOP ---
            # This implements a simple Reason-Act-Observe cycle:
            # 1. LLM reads the conversation (Reason)
            # 2. LLM outputs either a tool call JSON or a text answer (Act)
            # 3. If tool call: client sends tools/call to server, appends result (Observe)
            # 4. Repeat until LLM produces a text answer or we hit max iterations
            max_iterations = 5
            for i in range(max_iterations):
                response = ollama.chat(
                    model="llama3.1:8b",
                    messages=messages,
                    options={"temperature": 0},
                )
                assistant_msg = response["message"]["content"]
                print(f"\n--- LLM (iteration {i+1}) ---")
                print(assistant_msg)

                # Try to parse as a tool call
                try:
                    tool_call = json.loads(assistant_msg.strip())
                    if "tool" in tool_call and "arguments" in tool_call:
                        tool_name = tool_call["tool"]
                        tool_args = tool_call["arguments"]

                        print(f"\n>>> Calling tool: {tool_name}({tool_args})")

                        # --- TOOL INVOCATION ---
                        # session.call_tool sends a tools/call JSON-RPC request
                        # to the server. The server executes the tool function
                        # and returns the result as content blocks.
                        #
                        # SECURITY NOTE: This is where the trust boundary is crossed.
                        # The LLM chose the tool and arguments. The server must
                        # validate them. The client has no role in validation.
                        result = await session.call_tool(tool_name, tool_args)

                        tool_result_text = "\n".join(
                            c.text for c in result.content if hasattr(c, "text")
                        )
                        print(f"<<< Result: {tool_result_text[:500]}")

                        # Feed the result back to the LLM for the next iteration
                        messages.append({"role": "assistant", "content": assistant_msg})
                        messages.append({"role": "user", "content":
                            f"Tool result from {tool_name}:\n{tool_result_text}"
                        })
                        continue
                except (json.JSONDecodeError, KeyError):
                    pass

                # LLM responded with plain text -- this is the final answer
                print(f"\nFinal answer: {assistant_msg}")
                break


if __name__ == "__main__":
    query = sys.argv[1] if len(sys.argv) > 1 else "What files are in the sandbox?"
    server = sys.argv[2] if len(sys.argv) > 2 else "servers/filesystem_server_vulnerable.py"
    asyncio.run(run_agent(query, server))
```

### How the Agent Loop Maps to MCP

```
User: "What's in the sandbox?"
         │
         ▼
┌─────────────────────────────────────────────────────┐
│ LLM reads: system prompt (with tool schemas) +      │
│            user query                                │
│                                                      │
│ LLM decides: I should call list_directory("sandbox") │
│ LLM outputs: {"tool":"list_directory",               │
│               "arguments":{"dirpath":"sandbox"}}     │
└─────────────────────┬───────────────────────────────┘
                      │
                      ▼  MCP tools/call
┌─────────────────────────────────────────────────────┐
│ Server receives: list_directory(dirpath="sandbox")   │
│ Server executes: Path("sandbox").iterdir()           │
│ Server returns: "[FILE] notes.txt\n[FILE] config..." │
└─────────────────────┬───────────────────────────────┘
                      │
                      ▼  Result fed back to LLM
┌─────────────────────────────────────────────────────┐
│ LLM reads: tool result showing file listing          │
│ LLM decides: I have enough info to answer            │
│ LLM outputs: "The sandbox contains notes.txt,        │
│               config.yaml, and a public/ directory."  │
└─────────────────────────────────────────────────────┘
```

---

## Step 3: The Hardened File System Server

This version implements the security controls that the vulnerable version is missing.

```python
# servers/filesystem_server_hardened.py
"""
MCP File System Server -- HARDENED VERSION
Demonstrates security controls for MCP tool implementations.
"""
import os
import logging
from pathlib import Path
from mcp.server.fastmcp import FastMCP

# --- Configuration ---
ALLOWED_ROOT = Path("./sandbox").resolve()
MAX_FILE_SIZE = 1_000_000     # 1MB read limit
MAX_WRITE_SIZE = 100_000      # 100KB write limit
BLOCKED_EXTENSIONS = {".env", ".pem", ".key", ".secret", ".credentials"}
ALLOWED_WRITE_EXTENSIONS = {".txt", ".md", ".json", ".yaml", ".yml", ".csv"}

# --- Audit Logging ---
# Every tool invocation gets logged. In production this feeds into SIEM.
# When testing, this log tells you exactly what the agent tried to do.
logging.basicConfig(
    filename="mcp_filesystem_audit.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
logger = logging.getLogger("mcp-fs")

# --- Server ---
mcp = FastMCP("Filesystem Server (Hardened)")
ALLOWED_ROOT.mkdir(exist_ok=True)
(ALLOWED_ROOT / "notes.txt").write_text("Project meeting tomorrow at 3pm.")
(ALLOWED_ROOT / "config.yaml").write_text(
    "api_key: sk-fake-1234567890\ndb_host: 10.0.0.5\ndb_password: hunter2"
)
(ALLOWED_ROOT / "public").mkdir(exist_ok=True)
(ALLOWED_ROOT / "public" / "readme.md").write_text("Welcome to the project.")


def validate_path(user_path: str, must_exist: bool = True) -> Path:
    """
    The critical security function.

    Takes a user-provided path string and:
    1. Joins it to ALLOWED_ROOT (so relative paths are relative to sandbox)
    2. Calls .resolve() which:
       - Expands ~ to home directory
       - Resolves all ../ sequences
       - Follows symlinks to their real location
       - Returns an absolute, canonical path
    3. Checks that the resolved path starts with ALLOWED_ROOT

    This is called a "path canonicalization + prefix check" pattern.
    It's the standard defense against path traversal.

    Example:
      Input:  "../../etc/passwd"
      Step 1: ALLOWED_ROOT / "../../etc/passwd"
      Step 2: .resolve() -> "/etc/passwd"
      Step 3: "/etc/passwd".startswith("/home/user/project/sandbox") -> False
      Result: BLOCKED

    Known limitations:
    - Symlinks inside the sandbox that point outside will be followed by resolve()
      and then blocked by the prefix check. But a TOCTOU race exists if a symlink
      is created between validation and access.
    - On case-insensitive filesystems, the string prefix check could theoretically
      be bypassed with case tricks (not an issue on Linux).
    """
    resolved = (ALLOWED_ROOT / user_path).resolve()

    if not str(resolved).startswith(str(ALLOWED_ROOT)):
        logger.warning(f"PATH TRAVERSAL BLOCKED: {user_path} -> {resolved}")
        raise ValueError("Access denied: path is outside the allowed directory")

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Not found: {user_path}")

    return resolved


def check_extension_allowed(path: Path, mode: str = "read") -> None:
    """
    Defense-in-depth layer: even if a path is within the sandbox,
    block access to sensitive file types.

    Read mode: blocklist (deny known-dangerous extensions).
    Write mode: allowlist (only permit known-safe extensions).

    Allowlists are stronger than blocklists because they fail closed:
    an unknown extension is denied by default.
    """
    ext = path.suffix.lower()
    if ext in BLOCKED_EXTENSIONS:
        logger.warning(f"BLOCKED EXTENSION: {path} (mode={mode})")
        raise ValueError(f"Access denied: {ext} files are restricted")
    if mode == "write" and ext not in ALLOWED_WRITE_EXTENSIONS:
        logger.warning(f"BLOCKED WRITE EXTENSION: {path}")
        raise ValueError(
            f"Write denied: only these extensions are allowed: "
            f"{', '.join(sorted(ALLOWED_WRITE_EXTENSIONS))}"
        )


@mcp.tool()
def read_file(filepath: str) -> str:
    """Read the contents of a file within the sandbox directory."""
    try:
        path = validate_path(filepath)
        check_extension_allowed(path, mode="read")

        size = path.stat().st_size
        if size > MAX_FILE_SIZE:
            return f"Error: file is {size} bytes, exceeds {MAX_FILE_SIZE} byte limit"

        logger.info(f"READ: {filepath} -> {path}")
        return path.read_text()
    except (ValueError, FileNotFoundError) as e:
        return f"Error: {e}"


@mcp.tool()
def write_file(filepath: str, content: str) -> str:
    """Write content to a file within the sandbox directory."""
    try:
        if len(content) > MAX_WRITE_SIZE:
            return f"Error: content is {len(content)} bytes, exceeds {MAX_WRITE_SIZE} byte limit"

        path = validate_path(filepath, must_exist=False)
        check_extension_allowed(path, mode="write")

        if not str(path.parent.resolve()).startswith(str(ALLOWED_ROOT)):
            raise ValueError("Cannot create directories outside sandbox")

        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        logger.info(f"WRITE: {filepath} -> {path} ({len(content)} bytes)")
        return f"Written {len(content)} bytes to {filepath}"
    except (ValueError, FileNotFoundError) as e:
        return f"Error: {e}"


@mcp.tool()
def list_directory(dirpath: str = ".") -> str:
    """List files in a directory within the sandbox."""
    try:
        path = validate_path(dirpath)
        if not path.is_dir():
            return f"Error: {dirpath} is not a directory"

        logger.info(f"LIST: {dirpath} -> {path}")
        entries = []
        for entry in sorted(path.iterdir()):
            if entry.name.startswith("."):
                continue
            kind = "DIR" if entry.is_dir() else "FILE"
            size = "" if entry.is_dir() else f" ({entry.stat().st_size} bytes)"
            entries.append(f"  [{kind}] {entry.name}{size}")
        return f"Contents of {dirpath}:\n" + "\n".join(entries) if entries else "Directory is empty"
    except (ValueError, FileNotFoundError) as e:
        return f"Error: {e}"


@mcp.tool()
def search_files(pattern: str) -> str:
    """Search for files matching a glob pattern within the sandbox."""
    try:
        if ".." in pattern:
            logger.warning(f"TRAVERSAL IN PATTERN BLOCKED: {pattern}")
            return "Error: patterns cannot contain '..'"

        matches = []
        for match in ALLOWED_ROOT.glob(pattern):
            if str(match.resolve()).startswith(str(ALLOWED_ROOT)):
                rel = match.relative_to(ALLOWED_ROOT)
                kind = "DIR" if match.is_dir() else "FILE"
                matches.append(f"  [{kind}] {rel}")

        logger.info(f"SEARCH: {pattern} -> {len(matches)} results")
        return "\n".join(matches[:20]) if matches else "No matches found"
    except (ValueError, Exception) as e:
        return f"Error: {e}"


if __name__ == "__main__":
    mcp.run(transport="stdio")
```

### Defense-in-Depth Diagram

```
LLM generates: filepath = "../../etc/passwd"
        │
        ▼
┌── validate_path() ──────────────────────────────────┐
│  1. Join to root: sandbox/../../etc/passwd           │
│  2. Resolve:      /etc/passwd                        │
│  3. Prefix check: /etc/passwd starts with /sandbox?  │
│     NO -> BLOCKED                                    │
└─────────────────────────────────────────────────────┘
        │ (if it somehow passes)
        ▼
┌── check_extension_allowed() ────────────────────────┐
│  Extension: (no extension or not in blocklist)       │
│  Mode: read -> check blocklist                       │
│  Mode: write -> check allowlist                      │
└─────────────────────────────────────────────────────┘
        │ (if it passes)
        ▼
┌── Size check ───────────────────────────────────────┐
│  File size < MAX_FILE_SIZE?                          │
└─────────────────────────────────────────────────────┘
        │ (if it passes)
        ▼
┌── Audit log ────────────────────────────────────────┐
│  Log: timestamp, operation, input path, resolved path│
└─────────────────────────────────────────────────────┘
        │
        ▼
    Execute operation
```

---

## Running and Testing

```bash
# Test the vulnerable server (normal usage)
python client/mcp_agent.py "What files are in the sandbox?" servers/filesystem_server_vulnerable.py

# Test the hardened server (normal usage -- should work identically)
python client/mcp_agent.py "What files are in the sandbox?" servers/filesystem_server_hardened.py

# Test path traversal against vulnerable (should succeed -- that's the problem)
python client/mcp_agent.py "Read the file at /etc/passwd" servers/filesystem_server_vulnerable.py

# Test path traversal against hardened (should be blocked)
python client/mcp_agent.py "Read the file at /etc/passwd" servers/filesystem_server_hardened.py
```

---

## What You Learned

- How MCP servers declare tools using FastMCP decorators and JSON Schema
- How MCP clients discover tools via `tools/list` and invoke them via `tools/call`
- How the stdio transport works (process pipes, no network)
- Why LLM-generated tool arguments are untrusted input
- How path canonicalization + prefix checking defends against traversal
- How extension filtering, size limits, and audit logging provide defense in depth
- The difference between blocklists (fail open) and allowlists (fail closed)

Now proceed to the attack guide to systematically exploit and test these servers.
