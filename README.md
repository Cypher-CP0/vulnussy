```
____   ____    .__                                     
\   \ /   /_ __|  |   ____  __ __  ______ _________.__.
 \   Y   /  |  \  |  /    \|  |  \/  ___//  ___<   |  |
  \     /|  |  /  |_|   |  \  |  /\___ \ \___ \ \___  |
   \___/ |____/|____/___|  /____//____  >____  >/ ____|
                         \/           \/     \/ \/     
```

AI-powered bug bounty recon & triage terminal — powered by Claude + bbscout

## What it is

Vulnussy is an interactive terminal app that uses Claude as an intelligent orchestrator to drive [bbscout](https://github.com/Cypher-CP0/bbscout)'s recon, crawl, scan, and triage pipeline. Instead of running commands manually, you describe what you want and Claude decides what tools to run and in what order.

## Prerequisites

- [bbscout-mcp](https://github.com/Cypher-CP0/bbscout) built and in PATH
- Anthropic API key
- Go 1.21+

## Setup

```bash
git clone https://github.com/Cypher-CP0/vulnussy
cd vulnussy
go build -o vulnussy .

export ANTHROPIC_API_KEY=sk-ant-...
export BBSCOUT_MCP_PATH=/path/to/bbscout-mcp  # or add to PATH

./vulnussy
```

## Usage

```
vulnussy › scan launchdarkly.com
vulnussy › scan launchdarkly.com --scope app.launchdarkly.com,events.launchdarkly.com
vulnussy › triage caido-export.json --target launchdarkly.com
vulnussy › recon launchdarkly.com
vulnussy › clear
vulnussy › exit
```

## Architecture

```
vulnussy (terminal)
    ↓ Claude API (orchestrator)
    ↓ MCP over stdio
bbscout-mcp (subprocess)
    ├── recon  → subfinder, httpx, dnsx
    ├── crawl  → katana, gau, waybackurls
    ├── scan   → nuclei, subzy
    └── triage → Ollama (local LLM)
```