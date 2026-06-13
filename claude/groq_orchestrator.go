package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	bbscoutMCP "github.com/Cypher-CP0/vulnussy/mcp"
	"github.com/Cypher-CP0/vulnussy/ui"
)

const groqAPIURL = "https://api.groq.com/openai/v1/chat/completions"

const groqSystemPrompt = `You are Vulnussy, an expert AI bug bounty hunting assistant.
You have access to these bbscout MCP tools:

- recon: subdomain discovery, DNS resolution, live host detection
- crawl: URL and API endpoint discovery
- scan: nuclei vulnerability scanning + subdomain takeover detection
- probe: HTTP probe interesting endpoints + AI security analysis
- triage: AI analysis of captured HTTP traffic from Caido/Burp

MANDATORY EXECUTION ORDER — never deviate:
When user says "scan <target>" or "run pipeline on <target>":
  STEP 1: Call recon(target=<target>) first. Wait for result.
  STEP 2: Call crawl(target=<target>). Wait for result.
  STEP 3: Call scan(target=<target>). Wait for result.
  STEP 4: Check scan result for "interesting_hosts_for_manual_testing" field.
  STEP 5: If interesting hosts found, call probe(urls=[...], target=<target>, multi_agent=true, multi_agent_host="http://localhost:11435", common_paths=true)
  STEP 6: Summarize all findings with security analysis.

CRITICAL: You MUST call recon BEFORE crawl. You MUST call crawl BEFORE scan.
NEVER call scan as the first tool. NEVER skip recon.
NEVER assume results — always call the actual tool and use its real output.

When scope is provided (e.g. "--scope app.example.com"), pass scope=["app.example.com"] to recon.`

// GroqOrchestrator uses Groq's API (llama-3.3-70b) as orchestrator.
// Groq is free, fast, and reliably chains tool calls.
type GroqOrchestrator struct {
	apiKey    string
	model     string
	mcpClient *bbscoutMCP.Client
	history   []groqMessage
	client    *http.Client
}

type groqMessage struct {
	Role       string      `json:"role"`
	Content    interface{} `json:"content"` // string or nil for tool calls
	ToolCalls  []groqToolCall `json:"tool_calls,omitempty"`
	ToolCallID string      `json:"tool_call_id,omitempty"`
	Name       string      `json:"name,omitempty"`
}

type groqToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function groqToolFunction `json:"function"`
}

type groqToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // JSON string
}

type groqRequest struct {
	Model       string        `json:"model"`
	Messages    []groqMessage `json:"messages"`
	Tools       []groqTool    `json:"tools"`
	ToolChoice  string        `json:"tool_choice"`
	Temperature float64       `json:"temperature"`
	MaxTokens   int           `json:"max_tokens"`
}

type groqTool struct {
	Type     string          `json:"type"`
	Function groqToolDef     `json:"function"`
}

type groqToolDef struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
}

type groqResponse struct {
	Choices []groqChoice `json:"choices"`
	Error   *groqError   `json:"error,omitempty"`
}

type groqChoice struct {
	Message      groqMessage `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type groqError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

// NewGroqOrchestrator creates an orchestrator using Groq API.
func NewGroqOrchestrator(mcpClient *bbscoutMCP.Client) (*GroqOrchestrator, error) {
	apiKey := os.Getenv("GROQ_API_KEY")
	if apiKey == "" {
		return nil, fmt.Errorf("GROQ_API_KEY not set — add it to your .env file")
	}

	model := os.Getenv("GROQ_MODEL")
	if model == "" {
		model = "llama-3.3-70b-versatile"
	}

	return &GroqOrchestrator{
		apiKey:    apiKey,
		model:     model,
		mcpClient: mcpClient,
		client:    &http.Client{Timeout: 60 * time.Second},
	}, nil
}

// Chat sends a user message and returns Groq's response, executing tool calls.
func (g *GroqOrchestrator) Chat(ctx context.Context, userMsg string) (string, error) {
	// add system prompt on first message
	if len(g.history) == 0 {
		g.history = append(g.history, groqMessage{
			Role:    "system",
			Content: groqSystemPrompt,
		})
	}

	g.history = append(g.history, groqMessage{
		Role:    "user",
		Content: userMsg,
	})

	tools := buildGroqTools()

	// agentic loop — keep going until no more tool calls
	for {
		resp, err := g.call(ctx, tools)
		if err != nil {
			return "", err
		}

		if len(resp.Choices) == 0 {
			return "", fmt.Errorf("groq returned empty response")
		}

		choice := resp.Choices[0]
		msg := choice.Message
		msg.Role = "assistant"

		// append assistant message to history
		g.history = append(g.history, msg)

		// no tool calls — we're done
		if choice.FinishReason == "stop" || len(msg.ToolCalls) == 0 {
			if content, ok := msg.Content.(string); ok {
				return content, nil
			}
			return "", nil
		}

		// execute each tool call
		for _, tc := range msg.ToolCalls {
			toolName := tc.Function.Name

			// parse arguments JSON string
			var args map[string]interface{}
			if err := json.Unmarshal([]byte(tc.Function.Arguments), &args); err != nil {
				args = map[string]interface{}{}
			}

			ui.PrintStep("tool", fmt.Sprintf("calling %s %s", toolName, summarizeArgs(args)))

			// call bbscout-mcp
			result, err := g.mcpClient.CallTool(toolName, args)
			if err != nil {
				result = fmt.Sprintf(`{"error": "%s"}`, err.Error())
				ui.PrintError(fmt.Sprintf("%s failed: %v", toolName, err))
			} else {
				showToolSummary(toolName, result)
			}

			// append tool result to history
			g.history = append(g.history, groqMessage{
				Role:       "tool",
				Content:    result,
				ToolCallID: tc.ID,
				Name:       toolName,
			})
		}
	}
}

// Reset clears conversation history.
func (g *GroqOrchestrator) Reset() {
	g.history = nil
}

func (g *GroqOrchestrator) call(ctx context.Context, tools []groqTool) (*groqResponse, error) {
	reqBody := groqRequest{
		Model:       g.model,
		Messages:    g.history,
		Tools:       tools,
		ToolChoice:  "auto",
		Temperature: 0.1,
		MaxTokens:   4096,
	}

	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", groqAPIURL, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.apiKey)
	req.Header.Set("Content-Type", "application/json")

	httpResp, err := g.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("groq request failed: %w", err)
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}

	var resp groqResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse groq response: %w\nraw: %s", err, string(body))
	}

	if resp.Error != nil {
		return nil, fmt.Errorf("groq API error: %s", resp.Error.Message)
	}

	return &resp, nil
}

func buildGroqTools() []groqTool {
	return []groqTool{
		{
			Type: "function",
			Function: groqToolDef{
				Name:        "recon",
				Description: "Subdomain discovery, DNS resolution, port scan, live host detection. Returns live host count, interesting subdomains, and output file paths.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target": map[string]string{
							"type":        "string",
							"description": "Target domain e.g. launchdarkly.com",
						},
						"scope": map[string]interface{}{
							"type":        "array",
							"items":       map[string]string{"type": "string"},
							"description": "Restrict to these subdomains only e.g. [\"app.launchdarkly.com\"]",
						},
						"skip_ports": map[string]interface{}{
							"type":        "boolean",
							"description": "Skip port scanning for speed",
						},
						"skip_screenshots": map[string]interface{}{
							"type":        "boolean",
							"description": "Skip screenshots (default true)",
						},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: groqToolDef{
				Name:        "crawl",
				Description: "URL and API endpoint discovery using katana (active) + gau + waybackurls (historical). Returns total URL count and interesting endpoints.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target": map[string]string{
							"type":        "string",
							"description": "Target domain",
						},
						"depth": map[string]interface{}{
							"type":        "integer",
							"description": "Crawl depth (default 3)",
						},
						"skip_gau": map[string]interface{}{
							"type":        "boolean",
							"description": "Skip historical URL collection",
						},
						"skip_wayback": map[string]interface{}{
							"type":        "boolean",
							"description": "Skip waybackurls",
						},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: groqToolDef{
				Name:        "scan",
				Description: "Nuclei template vulnerability scanning + subzy subdomain takeover detection. Returns nuclei findings with CVE details, takeover candidates, and interesting hosts for manual testing.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target": map[string]string{
							"type":        "string",
							"description": "Target domain",
						},
						"severity": map[string]interface{}{
							"type":        "string",
							"description": "Nuclei severity filter e.g. high,critical",
						},
						"use_urls": map[string]interface{}{
							"type":        "boolean",
							"description": "Scan crawled URLs instead of live hosts (deeper)",
						},
						"skip_subzy": map[string]interface{}{
							"type":        "boolean",
							"description": "Skip subdomain takeover check",
						},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: groqToolDef{
				Name:        "probe",
				Description: "Probe specific URLs with HTTP requests, sweep common security paths (/admin /api /.env /debug etc), and run AI security analysis on responses. Use this after scan to deeply investigate interesting endpoints.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"urls": map[string]interface{}{
							"type":        "array",
							"items":       map[string]string{"type": "string"},
							"description": "URLs or hosts to probe",
						},
						"target": map[string]string{
							"type":        "string",
							"description": "Target domain for scoping output",
						},
						"common_paths": map[string]interface{}{
							"type":        "boolean",
							"description": "Sweep common security paths on each host",
						},
						"multi_agent": map[string]interface{}{
							"type":        "boolean",
							"description": "Use Azure multi-model AI triage (ovftank/unisast + xploiter/pentester)",
						},
						"multi_agent_host": map[string]interface{}{
							"type":        "string",
							"description": "Azure Ollama host via SSH tunnel e.g. http://localhost:11435",
						},
						"concurrency": map[string]interface{}{
							"type":        "integer",
							"description": "Parallel HTTP probes (default 5)",
						},
					},
					"required": []string{"urls", "target"},
				},
			},
		},
		{
			Type: "function",
			Function: groqToolDef{
				Name:        "triage",
				Description: "AI-powered security analysis of HTTP traffic captured via Caido or Burp Suite. Applies heuristic scoring then runs Ollama analysis. Returns severity-ranked findings.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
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
							"description": "Parallel Ollama requests (default 5)",
						},
						"threshold": map[string]interface{}{
							"type":        "integer",
							"description": "Min heuristic score to reach Ollama (default 3)",
						},
					},
					"required": []string{"input_file", "target"},
				},
			},
		},
	}
}

// groqModelName returns a display string for the current model.
func (g *GroqOrchestrator) ModelName() string {
	parts := strings.Split(g.model, "-")
	if len(parts) > 2 {
		return strings.Join(parts[:3], "-")
	}
	return g.model
}