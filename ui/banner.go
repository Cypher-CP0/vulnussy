package ui

import (
	"fmt"

	"github.com/fatih/color"
)

// color theme — blue + red
var (
	Blue    = color.New(color.FgBlue, color.Bold)
	Red     = color.New(color.FgRed, color.Bold)
	Cyan    = color.New(color.FgCyan)
	White   = color.New(color.FgWhite, color.Bold)
	Dim     = color.New(color.FgWhite, color.Faint)
	Success = color.New(color.FgGreen, color.Bold)
	Warn    = color.New(color.FgYellow)
	Err     = color.New(color.FgRed)

	// prompt colors
	PromptArrow = color.New(color.FgBlue, color.Bold)
	PromptText  = color.New(color.FgWhite)

	// severity colors
	Critical = color.New(color.FgRed, color.Bold)
	High     = color.New(color.FgRed)
	Medium   = color.New(color.FgYellow)
	Low      = color.New(color.FgCyan)
	Info     = color.New(color.FgWhite)
)

const banner = `
____   ____    .__                                     
\   \ /   /_ __|  |   ____  __ __  ______ _________.__.
 \   Y   /  |  \  |  /    \|  |  \/  ___//  ___<   |  |
  \     /|  |  /  |_|   |  \  |  /\___ \ \___ \ \___  |
   \___/ |____/|____/___|  /____//____  >____  >/ ____|
                         \/           \/     \/ \/     `

const tagline = "  AI-powered bug bounty recon & triage"
const version = "  v0.1.0  |  powered by Claude + bbscout"

func PrintBanner() {
	fmt.Println()
	Blue.Println(banner)
	Red.Println(tagline)
	Dim.Println(version)
	fmt.Println()
}

func PrintHelp() {
	fmt.Println()
	White.Println("  Commands:")
	fmt.Println()
	Blue.Print("  scan ")
	White.Print("<target>")
	Dim.Println("                    Run full recon + scan pipeline")

	Blue.Print("  scan ")
	White.Print("<target>")
	Blue.Print(" --scope ")
	White.Print("<sub1,sub2>")
	Dim.Println("   Scan with scope restriction")

	Blue.Print("  triage ")
	White.Print("<export.json>")
	Blue.Print(" --target ")
	White.Print("<target>")
	Dim.Println("  AI triage of Caido export")

	Blue.Print("  recon ")
	White.Print("<target>")
	Dim.Println("                   Subdomain discovery only")

	Blue.Print("  crawl ")
	White.Print("<target>")
	Dim.Println("                   URL discovery only")

	fmt.Println()
	White.Println("  Options:")
	Blue.Print("  --scope  ")
	Dim.Println("Comma-separated in-scope subdomains")
	Blue.Print("  --severity ")
	Dim.Println("Nuclei severity (low,medium,high,critical)")
	Blue.Print("  --model  ")
	Dim.Println("Ollama model override")
	fmt.Println()
	Dim.Println("  Type 'exit' or Ctrl+C to quit")
	fmt.Println()
}

func PrintStep(step, msg string) {
	Blue.Printf("  [%s] ", step)
	White.Println(msg)
}

func PrintToolResult(tool, msg string) {
	Red.Printf("  ◆ %s ", tool)
	Cyan.Println(msg)
}

func PrintFinding(severity, category, url, description string) {
	fmt.Print("  ")
	switch severity {
	case "critical":
		Critical.Printf("🔴 CRITICAL")
	case "high":
		High.Printf("🟠 HIGH")
	case "medium":
		Medium.Printf("🟡 MEDIUM")
	case "low":
		Low.Printf("🔵 LOW")
	default:
		Info.Printf("⚪ INFO")
	}
	White.Printf("  [%s]\n", category)
	Dim.Printf("     %s\n", url)
	fmt.Printf("     %s\n", description)
	fmt.Println()
}

func PrintError(msg string) {
	Err.Printf("  ✗ %s\n", msg)
}

func PrintSuccess(msg string) {
	Success.Printf("  ✓ %s\n", msg)
}

func PrintInfo(msg string) {
	Dim.Printf("  · %s\n", msg)
}