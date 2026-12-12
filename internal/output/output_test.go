package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Heineck66/HeineckRedSearcher/internal/search"
)

func TestTruncate(t *testing.T) {
	tests := []struct {
		name  string
		input string
		max   int
		want  string
	}{
		{"fits", "short", 10, "short"},
		{"ascii", "0123456789", 7, "0123..."},
		{"utf8 safe", "Apache — Path Traversal", 10, "Apache ..."},
		{"max 3 no panic", "abcdef", 3, "abc"},
		{"max 1 no panic", "abcdef", 1, "a"},
		{"max 0", "abcdef", 0, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := truncate(tc.input, tc.max)
			if !utf8.ValidString(got) {
				t.Errorf("truncate produced invalid UTF-8: %q", got)
			}
			if got != tc.want {
				t.Errorf("truncate(%q, %d) = %q, want %q", tc.input, tc.max, got, tc.want)
			}
		})
	}
}

func TestFrenderJSON(t *testing.T) {
	t.Run("nil results encodes as empty JSON array", func(t *testing.T) {
		var buf bytes.Buffer
		if err := FrenderJSON(&buf, nil); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := strings.TrimSpace(buf.String()); got != "[]" {
			t.Errorf("got %q, want []", got)
		}
	})

	t.Run("encodes severity as string", func(t *testing.T) {
		var buf bytes.Buffer
		err := FrenderJSON(&buf, []search.Result{
			{Source: "NVD", Title: "CVE-2021-41773", Severity: search.SeverityHigh, URL: "https://example.com"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		var decoded []map[string]any
		if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		if decoded[0]["severity"] != "HIGH" {
			t.Errorf("severity = %v, want HIGH", decoded[0]["severity"])
		}
	})
}

func TestFrenderTable(t *testing.T) {
	t.Run("displays CVSS score, full URL, and verbose details", func(t *testing.T) {
		var buf bytes.Buffer
		longURL := "https://github.com/some-very-long-organization-name/apache-2-4-49-path-traversal-exploit-poc"
		FrenderTable(&buf, []search.Result{
			{
				Source:      "NVD",
				Title:       "CVE-2021-41773\nmultiline",
				Description: "line1\nline2 full description preserved in verbose mode",
				Severity:    search.SeverityCritical,
				CVSSScore:   9.8,
				URL:         longURL,
				CVEs:        []string{"CVE-2021-41773"},
				Extra:       map[string]string{"path": "/usr/share/exploitdb/50383.sh"},
			},
		}, true)

		out := buf.String()
		if !strings.Contains(out, "CRITICAL 9.8") {
			t.Errorf("expected CVSS score in severity column, got:\n%s", out)
		}
		if !strings.Contains(out, longURL) {
			t.Errorf("expected untruncated clickable URL, got:\n%s", out)
		}
		if !strings.Contains(out, "line1 line2 full description preserved in verbose mode") {
			t.Errorf("expected full sanitized description in verbose output, got:\n%s", out)
		}
		if !strings.Contains(out, "CVEs: CVE-2021-41773") || !strings.Contains(out, "Path: /usr/share/exploitdb/50383.sh") {
			t.Errorf("expected CVEs and Path metadata in verbose output, got:\n%s", out)
		}
	})

	t.Run("non-verbose keeps compact single row per result", func(t *testing.T) {
		var buf bytes.Buffer
		FrenderTable(&buf, []search.Result{
			{
				Source:      "NVD",
				Title:       "CVE-2021-41773\nmultiline",
				Description: "hidden in compact mode",
				Severity:    search.SeverityHigh,
				CVSSScore:   7.5,
				URL:         "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
			},
		}, false)

		lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 lines (header, divider, 1 row), got %d:\n%s", len(lines), buf.String())
		}
		if strings.Contains(buf.String(), "hidden in compact mode") {
			t.Errorf("description should not render in compact mode")
		}
	})

	t.Run("empty results prints message", func(t *testing.T) {
		var buf bytes.Buffer
		FrenderTable(&buf, nil, false)
		if !strings.Contains(buf.String(), "No results found.") {
			t.Errorf("unexpected output: %q", buf.String())
		}
	})
}

func TestFrenderErrors(t *testing.T) {
	var buf bytes.Buffer
	FrenderErrors(&buf, []search.SourceError{
		{Source: "Google", Err: errors.New("missing key")},
	})
	if !strings.Contains(buf.String(), "Google: missing key") {
		t.Errorf("unexpected error output: %q", buf.String())
	}
}
