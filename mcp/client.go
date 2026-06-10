package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
)

// Client manages a bbscout-mcp subprocess and communicates via JSON-RPC over stdio.
type Client struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader

	mu      sync.Mutex
	pending map[int64]chan *jsonRPCResponse
	nextID  atomic.Int64
}

type jsonRPCRequest struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      int64       `json:"id"`
	Method  string      `json:"method"`
	Params  interface{} `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type initializeParams struct {
	ProtocolVersion string             `json:"protocolVersion"`
	Capabilities    map[string]interface{} `json:"capabilities"`
	ClientInfo      clientInfo         `json:"clientInfo"`
}

type clientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type callToolParams struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}

// NewClient creates a new MCP client, spawning bbscout-mcp as a subprocess.
// bbscoutMCPPath is the path to the bbscout-mcp binary.
func NewClient(bbscoutMCPPath string) (*Client, error) {
	// find bbscout-mcp — check arg, then PATH, then same dir as vulnussy
	if bbscoutMCPPath == "" {
		if path, err := exec.LookPath("bbscout-mcp"); err == nil {
			bbscoutMCPPath = path
		} else {
			// try same directory as current executable
			exe, _ := os.Executable()
			dir := exe[:len(exe)-len("/vulnussy")]
			candidate := dir + "/bbscout-mcp"
			if _, err := os.Stat(candidate); err == nil {
				bbscoutMCPPath = candidate
			}
		}
	}

	if bbscoutMCPPath == "" {
		return nil, fmt.Errorf("bbscout-mcp not found — add to PATH or set BBSCOUT_MCP_PATH")
	}

	cmd := exec.Command(bbscoutMCPPath)
	cmd.Stderr = os.Stderr
	// run bbscout-mcp from its own directory so it finds config.yaml and output/
	cmd.Dir = filepath.Dir(bbscoutMCPPath)
	// pass full environment so bbscout-mcp inherits PATH and tool locations
	cmd.Env = os.Environ()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start bbscout-mcp: %w", err)
	}

	c := &Client{
		cmd:     cmd,
		stdin:   stdin,
		stdout:  bufio.NewReader(stdout),
		pending: make(map[int64]chan *jsonRPCResponse),
	}

	// start response reader goroutine
	go c.readResponses()

	// initialize MCP session
	if err := c.initialize(); err != nil {
		c.Close()
		return nil, fmt.Errorf("mcp initialize: %w", err)
	}

	return c, nil
}

// CallTool calls an MCP tool and returns the text result.
func (c *Client) CallTool(name string, args map[string]interface{}) (string, error) {
	id := c.nextID.Add(1)

	req := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  "tools/call",
		Params: callToolParams{
			Name:      name,
			Arguments: args,
		},
	}

	ch := make(chan *jsonRPCResponse, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.send(req); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return "", err
	}

	resp := <-ch
	if resp.Error != nil {
		return "", fmt.Errorf("mcp error %d: %s", resp.Error.Code, resp.Error.Message)
	}

	// parse tool result
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return "", fmt.Errorf("parse result: %w", err)
	}

	if len(result.Content) == 0 {
		return "", fmt.Errorf("empty result from tool %s", name)
	}

	return result.Content[0].Text, nil
}

// Close shuts down the bbscout-mcp subprocess.
func (c *Client) Close() {
	c.stdin.Close()
	c.cmd.Wait()
}

func (c *Client) initialize() error {
	id := c.nextID.Add(1)

	req := jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  "initialize",
		Params: initializeParams{
			ProtocolVersion: "2024-11-05",
			Capabilities:    map[string]interface{}{},
			ClientInfo:      clientInfo{Name: "vulnussy", Version: "0.1.0"},
		},
	}

	ch := make(chan *jsonRPCResponse, 1)
	c.mu.Lock()
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.send(req); err != nil {
		return err
	}

	resp := <-ch
	if resp.Error != nil {
		return fmt.Errorf("initialize error: %s", resp.Error.Message)
	}

	// send initialized notification
	notif := map[string]interface{}{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}
	return c.send(notif)
}

func (c *Client) send(v interface{}) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = c.stdin.Write(b)
	return err
}

func (c *Client) readResponses() {
	for {
		line, err := c.stdout.ReadString('\n')
		if err != nil {
			return
		}
		if len(line) == 0 {
			continue
		}

		var resp jsonRPCResponse
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			continue
		}

		// notifications have no ID — ignore
		if resp.ID == 0 {
			continue
		}

		c.mu.Lock()
		ch, ok := c.pending[resp.ID]
		if ok {
			delete(c.pending, resp.ID)
		}
		c.mu.Unlock()

		if ok {
			ch <- &resp
		}
	}
}