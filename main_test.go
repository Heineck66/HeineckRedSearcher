package main

import (
	"strings"
	"testing"

	"github.com/Heineck66/HeineckRedSearcher/internal/config"
)

func TestBuildSources(t *testing.T) {
	cfg := &config.Config{
		DefaultSources: []string{"exploitdb", "nvd", "github", "kev", "google"},
	}

	tests := []struct {
		name      string
		filter    []string
		wantNames []string
		wantErr   string
	}{
		{
			name:      "uses defaults when filter empty",
			filter:    nil,
			wantNames: []string{"ExploitDB", "NVD", "GitHub", "CISA-KEV", "Google"},
		},
		{
			name:      "expands all-free alias without google",
			filter:    []string{"all-free"},
			wantNames: []string{"ExploitDB", "NVD", "GitHub", "CISA-KEV", "CIRCL"},
		},
		{
			name:      "deduplicates and trims filter",
			filter:    []string{" NVD ", "github", "nvd", "kev"},
			wantNames: []string{"NVD", "GitHub", "CISA-KEV"},
		},
		{
			name:    "rejects unknown sources with helpful error",
			filter:  []string{"nvd", "bogus"},
			wantErr: "unknown source(s): bogus",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sources, err := buildSources(cfg, tc.filter)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(sources) != len(tc.wantNames) {
				t.Fatalf("got %d sources, want %d", len(sources), len(tc.wantNames))
			}
			for i, want := range tc.wantNames {
				if sources[i].Name() != want {
					t.Errorf("source[%d].Name() = %q, want %q", i, sources[i].Name(), want)
				}
			}
		})
	}
}

func TestRunValidations(t *testing.T) {
	t.Run("invalid CVE ID", func(t *testing.T) {
		err := runCVE("not-a-cve", &cveOptions{timeout: 5})
		if err == nil || !strings.Contains(err.Error(), "invalid CVE ID") {
			t.Fatalf("err = %v, want invalid CVE ID error", err)
		}
	})

	t.Run("non-positive timeout rejected on search", func(t *testing.T) {
		err := runSearch([]string{"apache"}, &searchOptions{timeout: 0})
		if err == nil || !strings.Contains(err.Error(), "timeout must be positive") {
			t.Fatalf("err = %v, want timeout error", err)
		}
	})

	t.Run("non-positive timeout rejected on cve", func(t *testing.T) {
		err := runCVE("CVE-2021-41773", &cveOptions{timeout: 0})
		if err == nil || !strings.Contains(err.Error(), "timeout must be positive") {
			t.Fatalf("err = %v, want timeout error", err)
		}
	})
}
