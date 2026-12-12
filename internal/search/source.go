package search

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	DefaultMaxResults = 15
	maxResponseBytes  = 10 << 20 // 10 MiB
	userAgent         = "HeineckRedSearcher/0.1"
)

var (
	cvePattern       = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	cveSearchPattern = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
)

// IsCVE reports whether s is a valid CVE identifier (e.g. CVE-2021-41773).
func IsCVE(s string) bool {
	return cvePattern.MatchString(strings.TrimSpace(s))
}

func extractCVEsFromText(s string) []string {
	matches := cveSearchPattern.FindAllString(s, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	cves := make([]string, 0, len(matches))
	for _, m := range matches {
		id := strings.ToUpper(m)
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			cves = append(cves, id)
		}
	}
	return cves
}

type Severity int

const (
	SeverityUnknown Severity = iota
	SeverityLow
	SeverityMedium
	SeverityHigh
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "-"
	}
}

func (s Severity) MarshalJSON() ([]byte, error) {
	label := s.String()
	if s == SeverityUnknown {
		label = "UNKNOWN"
	}
	return json.Marshal(label)
}

func (s *Severity) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		*s = SeverityCritical
	case "HIGH":
		*s = SeverityHigh
	case "MEDIUM":
		*s = SeverityMedium
	case "LOW":
		*s = SeverityLow
	case "UNKNOWN", "-", "":
		*s = SeverityUnknown
	default:
		return fmt.Errorf("unknown severity: %q", raw)
	}
	return nil
}

func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

func clampMaxResults(maxResults, minVal, maxVal int) int {
	if maxResults <= 0 {
		maxResults = DefaultMaxResults
	}
	if maxResults < minVal {
		return minVal
	}
	if maxResults > maxVal {
		return maxVal
	}
	return maxResults
}

func truncateRunes(s string, max int) string {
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

type Result struct {
	Source      string            `json:"source"`
	Title       string            `json:"title"`
	Description string            `json:"description,omitempty"`
	Severity    Severity          `json:"severity"`
	CVSSScore   float64           `json:"cvss_score,omitempty"`
	URL         string            `json:"url"`
	CVEs        []string          `json:"cves,omitempty"`
	Extra       map[string]string `json:"extra,omitempty"`
}

type Source interface {
	Name() string
	Search(ctx context.Context, query string, maxResults int) ([]Result, error)
}
