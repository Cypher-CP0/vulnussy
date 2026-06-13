package claude

import (
	"encoding/json"
	"fmt"

	"github.com/Cypher-CP0/vulnussy/ui"
)

// summarizeArgs returns a short display string of tool arguments.
func summarizeArgs(args map[string]interface{}) string {
	if target, ok := args["target"].(string); ok {
		if urls, ok := args["urls"].([]interface{}); ok {
			return fmt.Sprintf("target=%s urls=%d", target, len(urls))
		}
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

// showToolSummary prints a brief summary of tool output to the terminal.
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
		if hosts, ok := data["interesting_hosts_for_manual_testing"].([]interface{}); ok && len(hosts) > 0 {
			ui.PrintInfo(fmt.Sprintf("%d hosts flagged for probe: %v", len(hosts), hosts))
		}
	case "probe":
		ui.PrintToolResult("probe", fmt.Sprintf(
			"probed %v URLs → %v findings",
			data["responses"], data["findings"],
		))
		if counts, ok := data["severity_counts"].(map[string]interface{}); ok {
			for sev, count := range counts {
				ui.PrintInfo(fmt.Sprintf("%s: %v", sev, count))
			}
		}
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