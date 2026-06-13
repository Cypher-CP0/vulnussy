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

type QwenOrchestrator struct {
	host       string
	model      string
	mcpClient  *bbscoutMCP.Client
	history    []ollamaMsg
	httpClient *http.Client
}

type ollamaMsg struct {
	Role      string     `json:"role"`
	Content   string     `json:"content"`
	ToolCalls []toolCall `json:"tool_calls,omitempty"`
}

type toolCall struct {
	Function toolCallFunction `json:"function"`
}

type toolCallFunction struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

type ollamaChatRequest struct {
	Model    string       `json:"model"`
	Messages []ollamaMsg  `json:"messages"`
	Stream   bool         `json:"stream"`
	Tools    []ollamaTool `json:"tools"`
	Options  ollamaOpts   `json:"options"`
}

type ollamaTool struct {
	Type     string         `json:"type"`
	Function ollamaToolFunc `json:"function"`
}

type ollamaToolFunc struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
}

type ollamaOpts struct {
	Temperature float64 `json:"temperature"`
}

type ollamaChatResponse struct {
	Message ollamaMsg `json:"message"`
	Done    bool      `json:"done"`
}

const qwenSystemPrompt = `You are Vulnussy, an expert AI bug bounty hunting assistant.
You have access to these bbscout MCP tools:

- recon: subdomain discovery, DNS resolution, live host detection
- crawl: URL and API endpoint discovery
- scan: nuclei vulnerability scanning + subdomain takeover detection
- probe: HTTP probe interesting endpoints + AI triage of responses
- triage: AI analysis of captured HTTP traffic from Caido/Burp

STRICT PIPELINE RULES:
1. For "scan <target>": call recon → crawl → scan IN THIS ORDER
2. NEVER call scan before recon completes
3. After scan, if interesting_hosts_for_manual_testing is returned, call probe on them
4. For probe: pass multi_agent=true and multi_agent_host="http://localhost:11435"
5. When scope is provided, pass it to recon as scope array
6. Always summarize findings clearly after all tools complete

PROBE TOOL USAGE:
- Use probe on interesting hosts found by recon/scan
- Always set multi_agent=true for better security analysis via Azure models
- Set multi_agent_host="http://localhost:11435" (SSH tunnel to Azure VM)
- Set common_paths=true to sweep /admin, /api, /.env etc automatically

TOOL ORDER IS MANDATORY. Summarize clearly after completion.`

func NewQwenOrchestrator(mcpClient *bbscoutMCP.Client) (*QwenOrchestrator, error) {
	host := os.Getenv("OLLAMA_HOST")
	if host == "" {
		host = "http://localhost:11434"
	}
	model := os.Getenv("OLLAMA_MODEL")
	if model == "" {
		model = "qwen3:latest"
	}

	o := &QwenOrchestrator{
		host:       host,
		model:      model,
		mcpClient:  mcpClient,
		httpClient: &http.Client{Timeout: 300 * time.Second},
	}

	if err := o.ping(); err != nil {
		return nil, fmt.Errorf("ollama not reachable at %s: %w", host, err)
	}

	return o, nil
}

func (o *QwenOrchestrator) Chat(ctx context.Context, userMsg string) (string, error) {
	if len(o.history) == 0 {
		o.history = append(o.history, ollamaMsg{
			Role:    "system",
			Content: qwenSystemPrompt,
		})
	}

	o.history = append(o.history, ollamaMsg{
		Role:    "user",
		Content: userMsg,
	})

	tools := buildOllamaTools()

	for {
		resp, err := o.chat(ctx, tools)
		if err != nil {
			return "", err
		}

		resp.Message.Content = stripThinkTags(resp.Message.Content)
		o.history = append(o.history, resp.Message)

		if len(resp.Message.ToolCalls) == 0 {
			return resp.Message.Content, nil
		}

		for _, tc := range resp.Message.ToolCalls {
			toolName := tc.Function.Name
			args := tc.Function.Arguments

			ui.PrintStep("tool", fmt.Sprintf("calling %s %s", toolName, summarizeArgs(args)))

			result, err := o.mcpClient.CallTool(toolName, args)
			if err != nil {
				result = fmt.Sprintf(`{"error": "%s"}`, err.Error())
				ui.PrintError(fmt.Sprintf("%s failed: %v", toolName, err))
			} else {
				showToolSummary(toolName, result)
			}

			o.history = append(o.history, ollamaMsg{
				Role:    "tool",
				Content: result,
			})
		}
	}
}

func (o *QwenOrchestrator) Reset() {
	o.history = nil
}

func (o *QwenOrchestrator) chat(ctx context.Context, tools []ollamaTool) (*ollamaChatResponse, error) {
	reqBody := ollamaChatRequest{
		Model:    o.model,
		Messages: o.history,
		Stream:   false,
		Tools:    tools,
		Options:  ollamaOpts{Temperature: 0.1},
	}

	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST",
		fmt.Sprintf("%s/api/chat", o.host),
		bytes.NewReader(b),
	)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	httpResp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ollama request failed: %w", err)
	}
	defer httpResp.Body.Close()

	body, err := io.ReadAll(httpResp.Body)
	if err != nil {
		return nil, err
	}

	var resp ollamaChatResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("parse ollama response: %w", err)
	}

	return &resp, nil
}

func (o *QwenOrchestrator) ping() error {
	resp, err := o.httpClient.Get(fmt.Sprintf("%s/api/tags", o.host))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func buildOllamaTools() []ollamaTool {
	return []ollamaTool{
		{
			Type: "function",
			Function: ollamaToolFunc{
				Name:        "recon",
				Description: "Subdomain discovery, DNS resolution, port scan, live host detection.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target": map[string]string{"type": "string", "description": "Target domain"},
						"scope": map[string]interface{}{
							"type": "array", "items": map[string]string{"type": "string"},
							"description": "In-scope subdomains only",
						},
						"skip_ports": map[string]interface{}{"type": "boolean", "description": "Skip port scan"},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: ollamaToolFunc{
				Name:        "crawl",
				Description: "URL and API endpoint discovery using katana + gau + waybackurls.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target":   map[string]string{"type": "string", "description": "Target domain"},
						"depth":    map[string]interface{}{"type": "integer", "description": "Crawl depth"},
						"skip_gau": map[string]interface{}{"type": "boolean", "description": "Skip historical URLs"},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: ollamaToolFunc{
				Name:        "scan",
				Description: "Nuclei vulnerability scanning and subdomain takeover detection. Returns interesting hosts for probing.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"target":   map[string]string{"type": "string", "description": "Target domain"},
						"severity": map[string]interface{}{"type": "string", "description": "Severity filter"},
						"use_urls": map[string]interface{}{"type": "boolean", "description": "Scan crawled URLs"},
					},
					"required": []string{"target"},
				},
			},
		},
		{
			Type: "function",
			Function: ollamaToolFunc{
				Name:        "probe",
				Description: "Probe specific URLs with HTTP requests and AI triage. Use after scan on interesting hosts. Set multi_agent=true for Azure-powered analysis.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"urls": map[string]interface{}{
							"type": "array", "items": map[string]string{"type": "string"},
							"description": "URLs to probe",
						},
						"target":           map[string]string{"type": "string", "description": "Target domain"},
						"common_paths":     map[string]interface{}{"type": "boolean", "description": "Sweep /admin /api /.env etc"},
						"multi_agent":      map[string]interface{}{"type": "boolean", "description": "Use Azure multi-model triage"},
						"multi_agent_host": map[string]interface{}{"type": "string", "description": "Azure Ollama host via SSH tunnel"},
					},
					"required": []string{"urls", "target"},
				},
			},
		},
		{
			Type: "function",
			Function: ollamaToolFunc{
				Name:        "triage",
				Description: "AI analysis of HTTP traffic from Caido/Burp exports.",
				Parameters: map[string]interface{}{
					"type": "object",
					"properties": map[string]interface{}{
						"input_file":  map[string]string{"type": "string", "description": "Path to Caido JSON export"},
						"target":      map[string]string{"type": "string", "description": "Target domain"},
						"concurrency": map[string]interface{}{"type": "integer", "description": "Parallel requests"},
						"threshold":   map[string]interface{}{"type": "integer", "description": "Min heuristic score"},
					},
					"required": []string{"input_file", "target"},
				},
			},
		},
	}
}


func stripThinkTags(s string) string {
	if idx := strings.LastIndex(s, "</think>"); idx != -1 {
		s = strings.TrimSpace(s[idx+8:])
	}
	return s
}