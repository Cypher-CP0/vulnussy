package ui

import (
	"fmt"
	"strings"
)

// RenderResponse formats LLM markdown output for clean terminal display.
func RenderResponse(text string) {
	lines := strings.Split(text, "\n")
	inCodeBlock := false

	for _, line := range lines {
		// code blocks
		if strings.HasPrefix(line, "```") {
			if inCodeBlock {
				inCodeBlock = false
				Dim.Println("  " + strings.Repeat("─", 50))
			} else {
				inCodeBlock = true
				lang := strings.TrimPrefix(line, "```")
				if lang != "" {
					Dim.Printf("  ─── %s ", lang)
					Dim.Println(strings.Repeat("─", 44-len(lang)))
				} else {
					Dim.Println("  " + strings.Repeat("─", 50))
				}
			}
			continue
		}

		if inCodeBlock {
			Cyan.Println("  " + line)
			continue
		}

		// headers
		if strings.HasPrefix(line, "### ") {
			fmt.Println()
			Blue.Println("  " + strings.TrimPrefix(line, "### "))
			continue
		}
		if strings.HasPrefix(line, "## ") {
			fmt.Println()
			White.Println("  " + strings.TrimPrefix(line, "## "))
			Dim.Println("  " + strings.Repeat("─", 40))
			continue
		}
		if strings.HasPrefix(line, "# ") {
			fmt.Println()
			Blue.Println("  " + strings.ToUpper(strings.TrimPrefix(line, "# ")))
			Blue.Println("  " + strings.Repeat("═", 40))
			continue
		}

		// numbered list
		if len(line) > 2 && line[1] == '.' && line[0] >= '1' && line[0] <= '9' {
			num := string(line[0])
			rest := strings.TrimSpace(line[2:])
			Red.Printf("  %s. ", num)
			fmt.Println(renderInline(rest))
			continue
		}

		// bullet points
		if strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ") {
			Blue.Print("  ◆ ")
			fmt.Println(renderInline(strings.TrimPrefix(strings.TrimPrefix(line, "- "), "* ")))
			continue
		}

		// sub-bullets
		if strings.HasPrefix(line, "  - ") || strings.HasPrefix(line, "  * ") {
			Dim.Print("    · ")
			fmt.Println(renderInline(strings.TrimSpace(line[4:])))
			continue
		}

		// empty line
		if strings.TrimSpace(line) == "" {
			fmt.Println()
			continue
		}

		// regular text
		fmt.Println("  " + renderInline(line))
	}
}

// renderInline handles **bold**, `code`, and *italic* within a line.
func renderInline(text string) string {
	var result strings.Builder
	i := 0

	for i < len(text) {
		// **bold**
		if i+1 < len(text) && text[i] == '*' && text[i+1] == '*' {
			end := strings.Index(text[i+2:], "**")
			if end != -1 {
				content := text[i+2 : i+2+end]
				result.WriteString(White.Sprint(content))
				i += 4 + end
				continue
			}
		}

		// `code`
		if text[i] == '`' {
			end := strings.Index(text[i+1:], "`")
			if end != -1 {
				content := text[i+1 : i+1+end]
				result.WriteString(Cyan.Sprint(content))
				i += 2 + end
				continue
			}
		}

		// *italic*
		if text[i] == '*' {
			end := strings.Index(text[i+1:], "*")
			if end != -1 {
				content := text[i+1 : i+1+end]
				result.WriteString(Dim.Sprint(content))
				i += 2 + end
				continue
			}
		}

		result.WriteByte(text[i])
		i++
	}

	return result.String()
}