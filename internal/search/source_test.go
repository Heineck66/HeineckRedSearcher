package search

import (
	"encoding/json"
	"testing"
)

func TestSeverityFromCVSS(t *testing.T) {
	tests := []struct {
		name  string
		score float64
		want  Severity
	}{
		{"zero", 0, SeverityUnknown},
		{"negative", -1.0, SeverityUnknown},
		{"low min", 0.1, SeverityLow},
		{"low max", 3.9, SeverityLow},
		{"medium min", 4.0, SeverityMedium},
		{"medium max", 6.9, SeverityMedium},
		{"high min", 7.0, SeverityHigh},
		{"high max", 8.9, SeverityHigh},
		{"critical min", 9.0, SeverityCritical},
		{"critical max", 10.0, SeverityCritical},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SeverityFromCVSS(tc.score); got != tc.want {
				t.Errorf("SeverityFromCVSS(%v) = %v, want %v", tc.score, got, tc.want)
			}
		})
	}
}

func TestSeverityJSONRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		sev  Severity
		want string
	}{
		{"unknown", SeverityUnknown, `"UNKNOWN"`},
		{"low", SeverityLow, `"LOW"`},
		{"medium", SeverityMedium, `"MEDIUM"`},
		{"high", SeverityHigh, `"HIGH"`},
		{"critical", SeverityCritical, `"CRITICAL"`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(tc.sev)
			if err != nil {
				t.Fatalf("Marshal error: %v", err)
			}
			if string(data) != tc.want {
				t.Errorf("Marshal(%v) = %s, want %s", tc.sev, data, tc.want)
			}

			var decoded Severity
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatalf("Unmarshal error: %v", err)
			}
			if decoded != tc.sev {
				t.Errorf("Unmarshal(%s) = %v, want %v", data, decoded, tc.sev)
			}
		})
	}
}

func TestIsCVE(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"CVE-2021-41773", true},
		{"cve-2024-1234", true},
		{"  CVE-2023-123456  ", true},
		{"CVE-2021-123", false},
		{"Apache 2.4.49", false},
		{"2021-41773", false},
		{"", false},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			if got := IsCVE(tc.input); got != tc.want {
				t.Errorf("IsCVE(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestTruncateRunes(t *testing.T) {
	tests := []struct {
		name  string
		input string
		max   int
		want  string
	}{
		{"short", "hello", 10, "hello"},
		{"exact", "hello", 5, "hello"},
		{"truncate ascii", "hello world", 8, "hello..."},
		{"truncate utf8 em-dash", "CVE — résumé details", 8, "CVE —..."},
		{"max 3", "abcdef", 3, "abc"},
		{"max 2", "abcdef", 2, "ab"},
		{"max 0", "abcdef", 0, ""},
		{"negative", "abcdef", -5, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := truncateRunes(tc.input, tc.max); got != tc.want {
				t.Errorf("truncateRunes(%q, %d) = %q, want %q", tc.input, tc.max, got, tc.want)
			}
		})
	}
}
