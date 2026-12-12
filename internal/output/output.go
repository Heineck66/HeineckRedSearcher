package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Heineck66/HeineckRedSearcher/internal/search"
	"github.com/charmbracelet/lipgloss"
)

var (
	criticalStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF0000")).Bold(true)
	highStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF8700"))
	mediumStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFFF00"))
	lowStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#00FF00"))
	dimStyle      = lipgloss.NewStyle().Foreground(lipgloss.Color("#808080"))
	headerStyle   = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FFFFFF"))
	warnStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF8700"))
	sourceStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#00BFFF"))
)

func severityStyle(s search.Severity) lipgloss.Style {
	switch s {
	case search.SeverityCritical:
		return criticalStyle
	case search.SeverityHigh:
		return highStyle
	case search.SeverityMedium:
		return mediumStyle
	case search.SeverityLow:
		return lowStyle
	default:
		return dimStyle
	}
}

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

func singleLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func formatSeverity(r search.Result) string {
	label := r.Severity.String()
	if r.CVSSScore > 0 {
		return fmt.Sprintf("%s %.1f", label, r.CVSSScore)
	}
	return label
}

func wrapText(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := words[0]
	curLen := len([]rune(cur))
	for _, w := range words[1:] {
		wLen := len([]rune(w))
		if curLen+1+wLen > width {
			lines = append(lines, cur)
			cur = w
			curLen = wLen
		} else {
			cur += " " + w
			curLen += 1 + wLen
		}
	}
	lines = append(lines, cur)
	return lines
}

func RenderTable(results []search.Result, verbose bool) {
	FrenderTable(os.Stdout, results, verbose)
}

func FrenderTable(w io.Writer, results []search.Result, verbose bool) {
	if len(results) == 0 {
		fmt.Fprintln(w, dimStyle.Render("No results found."))
		return
	}

	srcW, titleW, sevW := 10, 48, 13
	if verbose {
		titleW = 60
	}

	header := fmt.Sprintf("  %-*s  %-*s  %-*s  %s",
		srcW, "SOURCE", titleW, "TITLE", sevW, "SEVERITY", "URL")
	fmt.Fprintln(w, headerStyle.Render(header))
	fmt.Fprintln(w, headerStyle.Render(strings.Repeat("─", srcW+titleW+sevW+48)))

	for _, r := range results {
		src := sourceStyle.Render(fmt.Sprintf("%-*s", srcW, truncate(singleLine(r.Source), srcW)))
		sev := severityStyle(r.Severity).Render(fmt.Sprintf("%-*s", sevW, formatSeverity(r)))

		title := singleLine(r.Title)
		extra := ""
		if stars, ok := r.Extra["stars"]; ok && stars != "0" {
			extra = " (" + stars + "*)"
		}

		line := fmt.Sprintf("  %s  %-*s  %s  %s",
			src,
			titleW, truncate(title+extra, titleW),
			sev,
			dimStyle.Render(singleLine(r.URL)))
		fmt.Fprintln(w, line)

		if verbose {
			renderVerboseDetails(w, r)
		}
	}
}

func renderVerboseDetails(w io.Writer, r search.Result) {
	if desc := singleLine(r.Description); desc != "" {
		for _, dl := range wrapText(desc, 100) {
			fmt.Fprintln(w, dimStyle.Render("      "+dl))
		}
	}
	var meta []string
	if len(r.CVEs) > 0 {
		meta = append(meta, "CVEs: "+strings.Join(r.CVEs, ", "))
	}
	if p := r.Extra["path"]; p != "" {
		meta = append(meta, "Path: "+p)
	}
	if rw := r.Extra["ransomware"]; rw != "" && rw != "Unknown" {
		meta = append(meta, "Ransomware: "+rw)
	}
	if lang := r.Extra["language"]; lang != "" {
		meta = append(meta, "Lang: "+lang)
	}
	if plat := r.Extra["platform"]; plat != "" {
		meta = append(meta, "Platform: "+plat)
	}
	if len(meta) > 0 {
		fmt.Fprintln(w, dimStyle.Render("      "+strings.Join(meta, " | ")))
	}
}

func RenderJSON(results []search.Result) error {
	return FrenderJSON(os.Stdout, results)
}

func FrenderJSON(w io.Writer, results []search.Result) error {
	if results == nil {
		results = []search.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(results)
}

func RenderErrors(errs []search.SourceError) {
	FrenderErrors(os.Stderr, errs)
}

func FrenderErrors(w io.Writer, errs []search.SourceError) {
	for _, e := range errs {
		fmt.Fprintln(w, warnStyle.Render("  ! "+e.Source+": "+e.Err.Error()))
	}
}
