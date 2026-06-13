package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/chzyer/readline"
	"github.com/fatih/color"

	claudePkg "github.com/Cypher-CP0/vulnussy/claude"
	mcpPkg "github.com/Cypher-CP0/vulnussy/mcp"
	"github.com/Cypher-CP0/vulnussy/ui"
)

// Orchestrator is the common interface for Claude and Qwen orchestrators.
type Orchestrator interface {
	Chat(ctx context.Context, msg string) (string, error)
	Reset()
}

func main() {
	// load .env before anything else
	loadEnv(".env")

	ui.PrintBanner()

	// find bbscout-mcp
	bbscoutPath := os.Getenv("BBSCOUT_MCP_PATH")

	// connect to bbscout-mcp
	ui.PrintInfo("connecting to bbscout-mcp...")
	mcpClient, err := mcpPkg.NewClient(bbscoutPath)
	if err != nil {
		ui.PrintError(fmt.Sprintf("could not start bbscout-mcp: %v", err))
		ui.PrintInfo("make sure bbscout-mcp is in your PATH or set BBSCOUT_MCP_PATH in .env")
		os.Exit(1)
	}
	defer mcpClient.Close()
	ui.PrintSuccess("bbscout-mcp connected")

	// pick orchestrator — qwen3 (local) or claude (API)
	var orchestrator Orchestrator
	useQwen := os.Getenv("ANTHROPIC_API_KEY") == "" || os.Getenv("ORCHESTRATOR") == "qwen"

	if useQwen {
		ui.PrintInfo("connecting to Ollama (qwen3 orchestrator)...")
		o, err := claudePkg.NewQwenOrchestrator(mcpClient)
		if err != nil {
			ui.PrintError(fmt.Sprintf("Ollama error: %v", err))
			ui.PrintInfo("make sure Ollama is running: ollama serve")
			os.Exit(1)
		}
		orchestrator = o
		ui.PrintSuccess(fmt.Sprintf("qwen3 orchestrator connected @ %s",
			getEnvOr("OLLAMA_HOST", "http://localhost:11434")))
	} else {
		ui.PrintInfo("connecting to Claude API...")
		o, err := claudePkg.NewOrchestrator(mcpClient)
		if err != nil {
			ui.PrintError(fmt.Sprintf("Claude API error: %v", err))
			ui.PrintInfo("add ANTHROPIC_API_KEY to .env or set ORCHESTRATOR=qwen to use local model")
			os.Exit(1)
		}
		orchestrator = o
		ui.PrintSuccess("Claude orchestrator connected")
	}
 
	fmt.Println()

	ui.PrintHelp()

	// set up readline
	rl, err := readline.NewEx(&readline.Config{
		Prompt:          buildPrompt(),
		HistoryFile:     os.Getenv("HOME") + "/.vulnussy_history",
		InterruptPrompt: "^C",
		EOFPrompt:       "exit",
		AutoComplete:    buildCompleter(),
	})
	if err != nil {
		ui.PrintError(fmt.Sprintf("readline: %v", err))
		os.Exit(1)
	}
	defer rl.Close()

	ctx := context.Background()

	// main input loop
	for {
		line, err := rl.Readline()
		if err != nil {
			break
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		switch {
		case line == "exit" || line == "quit":
			ui.PrintInfo("goodbye")
			return

		case line == "help":
			ui.PrintHelp()

		case line == "clear":
			orchestrator.Reset()
			ui.PrintInfo("conversation history cleared")

		default:
			fmt.Println()
			// start spinner while waiting for response
			spinner := ui.NewSpinner("thinking...")
			spinner.Start()
 
			response, err := orchestrator.Chat(ctx, line)
 
			spinner.Stop()
 
			if err != nil {
				ui.PrintError(fmt.Sprintf("error: %v", err))
				continue
			}
 
			if response != "" {
				fmt.Println()
				ui.RenderResponse(response)
				fmt.Println()
			}
		}
	}
}

// loadEnv reads a .env file and sets environment variables.
// Existing env vars take priority — won't overwrite what's already set.
func loadEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return // no .env file is fine
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// split on first = only
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		// strip surrounding quotes if present
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}

		// only set if not already in environment
		if os.Getenv(key) == "" {
			os.Setenv(key, val)
		}
	}
}

func getEnvOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func buildPrompt() string {
	blue := color.New(color.FgBlue, color.Bold)
	return blue.Sprint("vulnussy") + " › "
}

func buildCompleter() *readline.PrefixCompleter {
	return readline.NewPrefixCompleter(
		readline.PcItem("scan"),
		readline.PcItem("recon"),
		readline.PcItem("crawl"),
		readline.PcItem("triage"),
		readline.PcItem("help"),
		readline.PcItem("clear"),
		readline.PcItem("exit"),
	)
}

func wrapText(text string, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return text
	}
	var lines []string
	var current strings.Builder
	for _, word := range words {
		if current.Len()+len(word)+1 > width && current.Len() > 0 {
			lines = append(lines, current.String())
			current.Reset()
		}
		if current.Len() > 0 {
			current.WriteString(" ")
		}
		current.WriteString(word)
	}
	if current.Len() > 0 {
		lines = append(lines, current.String())
	}
	return strings.Join(lines, "\n")
}