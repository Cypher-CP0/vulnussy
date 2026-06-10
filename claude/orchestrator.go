package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"

	bbscoutMCP "github.com/Cypher-CP0/vulnussy/mcp"
	"github.com/Cypher-CP0/vulnussy/ui"
)

const systemPrompt = `You are Vulnussy, an expert AI bug bounty hunting assistant.
You have access to bbscout's security tools via MCP:

- recon: subdomain discovery, DNS resolution, live host detection
- crawl: URL and API endpoint discovery
- scan: nuclei vulnerability scanning + subdomain takeover detection
- triage: AI analysis of captured HTTP traffic from Caido/Burp

Your job is to intelligently orchestrate these tools to find security vulnerabilities.

When given a target:
1. Run recon to discover the attack surface
2. Run crawl to find endpoints
3. Run scan to check for known vulnerabilities
4. Summarize findings and suggest manual testing areas

When scope is provided, ONLY test those targets — respecting bug bounty program rules is critical.
Never suggest testing out-of-scope targets.
Be precise, technical, and actionable.`

// Orchestrator manages Claude API calls and tool use.
type Orchestrator struct {
	client    anthropic.Client
	mcpClient *bbscoutMCP.Client
	history   []anthropic.MessageParam
}

// NewOrchestrator creates a new Claude orchestrator.
func NewOrchestrator(mcpClient *bbscoutMCP.Client) (*Orchestrator, error) {
	apiKey := os.Getenv("ANTHROPIC_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("ANTHROPIC_API_KEY not set — add it to your .env file")
	}

	client := anthropic.NewClient(option.WithAPIKey(apiKey))

	return &Orchestrator{
		client:    client,
		mcpClient: mcpClient,
	}, nil
}

// Chat sends a user message and returns Claude's response, executing any tool calls.
func (o *Orchestrator) Chat(ctx context.Context, userMsg string) (string, error) {
	o.history = append(o.history, anthropic.NewUserMessage(
		anthropic.NewTextBlock(userMsg),
	))

	tools := buildTools()

	// agentic loop
	for {
		resp, err := o.client.Messages.New(ctx, anthropic.MessageNewParams{
			Model:     anthropic.ModelClaudeSonnet4_5,
			MaxTokens: int64(4096),
			System:    []anthropic.TextBlockParam{{Text: systemPrompt}},
			Tools:     tools,
			Messages:  o.history,
		})
		if err != nil {
			return "", fmt.Errorf("claude API: %w", err)
		}

		// append assistant response to history
		o.history = append(o.history, resp.ToParam())

		if resp.StopReason == anthropic.StopReasonEndTurn {
			// extract text from response
			for _, block := range resp.Content {
				if textBlock, ok := block.AsAny().(anthropic.TextBlock); ok {
					return textBlock.Text, nil
				}
			}
			return "", nil
		}

		if resp.StopReason != anthropic.StopReasonToolUse {
			break
		}

		// handle tool calls
		var toolResults []anthropic.ContentBlockParamUnion

		for _, block := range resp.Content {
			toolUse, ok := block.AsAny().(anthropic.ToolUseBlock)
			if !ok {
				continue
			}

			toolName := toolUse.Name
			toolID := toolUse.ID

			// Input is json.RawMessage — unmarshal to map
			var args map[string]interface{}
			json.Unmarshal(toolUse.Input, &args)
			if args == nil {
				args = map[string]interface{}{}
			}

			ui.PrintStep("tool", fmt.Sprintf("calling %s %s", toolName, summarizeArgs(args)))

			result, err := o.mcpClient.CallTool(toolName, args)
			if err != nil {
				result = fmt.Sprintf(`{"error": "%s"}`, err.Error())
				ui.PrintError(fmt.Sprintf("%s failed: %v", toolName, err))
			} else {
				showToolSummary(toolName, result)
			}

			toolResults = append(toolResults,
				anthropic.NewToolResultBlock(toolID, result, false),
			)
		}

		if len(toolResults) > 0 {
			o.history = append(o.history, anthropic.NewUserMessage(toolResults...))
		}
	}

	return "", nil
}

// Reset clears conversation history.
func (o *Orchestrator) Reset() {
	o.history = nil
}

func buildTools() []anthropic.ToolUnionParam {
	tools := []anthropic.ToolParam{
		{
			Name:        "recon",
			Description: anthropic.String("Subdomain discovery, DNS resolution, port scan, live host detection. Returns live host count and interesting subdomains."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Type: "object",
				Properties: map[string]interface{}{
					"target": map[string]string{
						"type":        "string",
						"description": "Target domain e.g. launchdarkly.com",
					},
					"scope": map[string]interface{}{
						"type":        "array",
						"items":       map[string]string{"type": "string"},
						"description": "In-scope subdomains only",
					},
					"skip_ports": map[string]interface{}{
						"type":        "boolean",
						"description": "Skip port scan for speed",
					},
				},
				Required: []string{"target"},
			},
		},
		{
			Name:        "crawl",
			Description: anthropic.String("URL and API endpoint discovery using katana + gau + waybackurls."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Type: "object",
				Properties: map[string]interface{}{
					"target": map[string]string{
						"type":        "string",
						"description": "Target domain e.g. launchdarkly.com",
					},
					"depth": map[string]interface{}{
						"type":        "integer",
						"description": "Crawl depth, default 3",
					},
					"skip_gau": map[string]interface{}{
						"type":        "boolean",
						"description": "Skip historical URL collection",
					},
				},
				Required: []string{"target"},
			},
		},
		{
			Name:        "scan",
			Description: anthropic.String("Nuclei vulnerability scanning and subdomain takeover detection."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Type: "object",
				Properties: map[string]interface{}{
					"target": map[string]string{
						"type":        "string",
						"description": "Target domain e.g. launchdarkly.com",
					},
					"severity": map[string]interface{}{
						"type":        "string",
						"description": "Severity filter: low,medium,high,critical",
					},
					"use_urls": map[string]interface{}{
						"type":        "boolean",
						"description": "Scan crawled URLs instead of live hosts",
					},
				},
				Required: []string{"target"},
			},
		},
		{
			Name:        "triage",
			Description: anthropic.String("AI analysis of HTTP traffic from Caido/Burp exports. Returns severity-ranked findings."),
			InputSchema: anthropic.ToolInputSchemaParam{
				Type: "object",
				Properties: map[string]interface{}{
					"input_file": map[string]string{
						"type":        "string",
						"description": "Path to Caido JSON export file",
					},
					"target": map[string]string{
						"type":        "string",
						"description": "Target domain to filter traffic by",
					},
					"concurrency": map[string]interface{}{
						"type":        "integer",
						"description": "Parallel Ollama requests, default 5",
					},
					"threshold": map[string]interface{}{
						"type":        "integer",
						"description": "Min heuristic score, default 3",
					},
				},
				Required: []string{"input_file", "target"},
			},
		},
	}

	// wrap each ToolParam in ToolUnionParam
	result := make([]anthropic.ToolUnionParam, len(tools))
	for i, t := range tools {
		t := t // capture
		result[i] = anthropic.ToolUnionParam{OfTool: &t}
	}
	return result
}

func summarizeArgs(args map[string]interface{}) string {
	if target, ok := args["target"].(string); ok {
		if scope, ok := args["scope"].([]interface{}); ok && len(scope) > 0 {
			return fmt.Sprintf("target=%s scope=%v", target, scope)
		}
		return fmt.Sprintf("target=%s", target)
	}
	if file, ok := args["input_file"].(string); ok {
		return fmt.Sprintf("file=%s", file)
	}
	return ""
}

func showToolSummary(toolName, result string) {
	var data map[string]interface{}
	if err := json.Unmarshal([]byte(result), &data); err != nil {
		return
	}

	switch toolName {
	case "recon":
		ui.PrintToolResult("recon", fmt.Sprintf(
			"found %v subdomains → %v live hosts",
			data["subdomains_found"], data["live_hosts"],
		))
		if interesting, ok := data["interesting_hosts"].([]interface{}); ok && len(interesting) > 0 {
			n := len(interesting)
			if n > 3 {
				n = 3
			}
			ui.PrintInfo(fmt.Sprintf("%d interesting: %v", len(interesting), interesting[:n]))
		}
	case "crawl":
		ui.PrintToolResult("crawl", fmt.Sprintf(
			"discovered %v URLs → %v interesting",
			data["total_urls"], data["interesting_urls"],
		))
	case "scan":
		ui.PrintToolResult("scan", fmt.Sprintf(
			"nuclei: %v findings, takeover candidates: %v",
			data["nuclei_findings"], data["takeover_candidates"],
		))
	case "triage":
		ui.PrintToolResult("triage", fmt.Sprintf(
			"analyzed %v entries → %v findings",
			data["analyzed"], data["findings"],
		))
		if counts, ok := data["severity_counts"].(map[string]interface{}); ok {
			for sev, count := range counts {
				ui.PrintInfo(fmt.Sprintf("%s: %v", sev, count))
			}
		}
	}
}