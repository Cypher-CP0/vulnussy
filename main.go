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

type Orchestrator interface {
	Chat(ctx context.Context, msg string) (string, error)
	Reset()
}

func main() {
	loadEnv(".env")
	ui.PrintBanner()

	bbscoutPath := os.Getenv("BBSCOUT_MCP_PATH")
	ui.PrintInfo("connecting to bbscout-mcp...")
	mcpClient, err := mcpPkg.NewClient(bbscoutPath)
	if err != nil {
		ui.PrintError(fmt.Sprintf("could not start bbscout-mcp: %v", err))
		ui.PrintInfo("set BBSCOUT_MCP_PATH in .env or add bbscout-mcp to PATH")
		os.Exit(1)
	}
	defer mcpClient.Close()
	ui.PrintSuccess("bbscout-mcp connected")

	// pick orchestrator — groq > claude > qwen (in priority order)
	var orchestrator Orchestrator
	orchestratorEnv := os.Getenv("ORCHESTRATOR")

	switch {
	case orchestratorEnv == "groq" || (orchestratorEnv == "" && os.Getenv("GROQ_API_KEY") != ""):
		ui.PrintInfo("connecting to Groq API (llama-3.3-70b)...")
		o, err := claudePkg.NewGroqOrchestrator(mcpClient)
		if err != nil {
			ui.PrintError(fmt.Sprintf("Groq error: %v", err))
			ui.PrintInfo("add GROQ_API_KEY to .env")
			os.Exit(1)
		}
		orchestrator = o
		ui.PrintSuccess(fmt.Sprintf("Groq connected — model: %s", o.ModelName()))

	case orchestratorEnv == "claude" || (orchestratorEnv == "" && os.Getenv("ANTHROPIC_API_KEY") != ""):
		ui.PrintInfo("connecting to Claude API...")
		o, err := claudePkg.NewOrchestrator(mcpClient)
		if err != nil {
			ui.PrintError(fmt.Sprintf("Claude API error: %v", err))
			os.Exit(1)
		}
		orchestrator = o
		ui.PrintSuccess("Claude connected")

	default:
		ui.PrintInfo("connecting to Ollama (qwen3 orchestrator)...")
		o, err := claudePkg.NewQwenOrchestrator(mcpClient)
		if err != nil {
			ui.PrintError(fmt.Sprintf("Ollama error: %v", err))
			ui.PrintInfo("make sure Ollama is running: ollama serve")
			os.Exit(1)
		}
		orchestrator = o
		ui.PrintSuccess(fmt.Sprintf("qwen3 connected @ %s",
			getEnvOr("OLLAMA_HOST", "http://localhost:11434")))
	}

	fmt.Println()
	ui.PrintHelp()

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

func loadEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if len(val) >= 2 {
			if (val[0] == '"' && val[len(val)-1] == '"') ||
				(val[0] == '\'' && val[len(val)-1] == '\'') {
				val = val[1 : len(val)-1]
			}
		}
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
	return color.New(color.FgBlue, color.Bold).Sprint("vulnussy") + " › "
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