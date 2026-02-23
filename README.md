# MCP Security Lab

Learn how MCP (Model Context Protocol) servers work by building them, then learn how they break by attacking them. A hands-on guide for security professionals.

Two MCP server types are covered, each with a separate build guide and attack guide:

**Server 1: File System** -- Exposes read, write, list, and search operations. Attack focus: path traversal, access control bypass, indirect prompt injection via poisoned files.

**Server 2: HTTP Proxy** -- Exposes URL fetching and API calls. Attack focus: SSRF, confused deputy / credential leakage, indirect prompt injection via fetched web pages, port scanning.

Both servers are built in vulnerable and hardened versions. All attack scripts run directly against the MCP protocol so you can see exactly what works and what gets blocked.

## Guides

| Guide | What It Covers |
|-------|---------------|
| [guide-1-build](https://github.com/Vect0rdecay/mcp-ocalypse/blob/main/1-mcp-file-system.md)| MCP architecture (tools, resources, transports, trust model), FastMCP decorators, vulnerable + hardened file system server, reusable MCP client agent |
| [guide-1-attack](https://github.com/Vect0rdecay/mcp-ocalypse/blob/main/1-attack-file-system-server.md)| Path traversal, directory enumeration, glob abuse, symlink escape, extension bypass, indirect prompt injection via document poisoning |
| guide-2-build-http-proxy| Network trust model, confused deputy problem, cloud metadata endpoints, vulnerable + hardened HTTP proxy, domain allowlists, IP range blocking, redirect validation |
| guide-2-attack-http-proxy| SSRF (localhost, cloud metadata, private ranges), credential leakage, port scanning, redirect bypass, full kill chain: fetched page injection to data exfiltration |

Start with Guide 1 Build, then Guide 1 Attack, then Guide 2 Build, then Guide 2 Attack.

## Quick Start

```bash
# Install Ollama for local LLM
curl -fsSL https://ollama.com/install.sh | sh
ollama pull llama3.1:8b

# Setup
python -m venv venv && source venv/bin/activate
pip install "mcp[cli]" httpx ollama
```

## Project Structure

```
mcp-security-lab/
├── client/
│   └── mcp_agent.py                    # Reusable MCP client agent
├── servers/
│   ├── filesystem_server_vulnerable.py
│   ├── filesystem_server_hardened.py
│   ├── http_server_vulnerable.py
│   └── http_server_hardened.py
├── targets/
│   └── fake_internal_service.py         # SSRF attack target
├── attacks/
│   ├── test_path_traversal.py
│   ├── test_indirect_injection.py
│   ├── test_symlink_escape.py
│   ├── test_extension_bypass.py
│   ├── test_ssrf.py
│   ├── test_confused_deputy.py
│   ├── test_injection_via_fetch.py
│   └── test_redirect_bypass.py
├── [guide-1-build-filesystem-server.md](https://github.com/Vect0rdecay/mcp-ocalypse/blob/main/1-mcp-file-system.md)
├── [guide-1-attack-filesystem-server.md](https://github.com/Vect0rdecay/mcp-ocalypse/blob/main/1-attack-file-system-server.md)
├── guide-2-build-http-proxy-server.md
├── guide-2-attack-http-proxy-server.md
└── README.md
```

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) with `llama3.1:8b`
- ~5 GB disk space for the model

## License

MIT

## Disclaimer

For authorized security testing and educational purposes only. Only test systems you own or have explicit permission to test.
