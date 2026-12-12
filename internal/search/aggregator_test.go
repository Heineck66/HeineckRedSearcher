package search

import (
	"context"
	"errors"
	"testing"
)

type stubSource struct {
	name    string
	results []Result
	err     error
}

func (s *stubSource) Name() string { return s.name }
func (s *stubSource) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.results, nil
}

func TestSearchAll(t *testing.T) {
	t.Run("aggregates, caps per source, and sorts deterministically", func(t *testing.T) {
		sources := []Source{
			&stubSource{
				name: "GitHub",
				results: []Result{
					{Source: "GitHub", Title: "z-repo", Severity: SeverityUnknown},
					{Source: "GitHub", Title: "a-repo", Severity: SeverityUnknown},
					{Source: "GitHub", Title: "overflow", Severity: SeverityUnknown},
				},
			},
			&stubSource{
				name: "NVD",
				results: []Result{
					{Source: "NVD", Title: "CVE-2021-2", Severity: SeverityHigh, CVSSScore: 7.5},
					{Source: "NVD", Title: "CVE-2021-1", Severity: SeverityCritical, CVSSScore: 9.8},
					{Source: "NVD", Title: "CVE-2021-3", Severity: SeverityHigh, CVSSScore: 8.8},
				},
			},
			&stubSource{
				name: "Google",
				err:  errors.New("missing key"),
			},
			&stubSource{
				name: "ExploitDB",
				err:  errors.New("searchsploit not found"),
			},
		}

		agg := SearchAll(context.Background(), sources, "Apache", 2)

		if len(agg.Results) != 4 {
			t.Fatalf("got %d results, want 4 (2 per successful source)", len(agg.Results))
		}
		wantTitles := []string{"CVE-2021-1", "CVE-2021-2", "a-repo", "z-repo"}
		for i, want := range wantTitles {
			if agg.Results[i].Title != want {
				t.Errorf("result[%d].Title = %q, want %q", i, agg.Results[i].Title, want)
			}
		}

		if len(agg.Errors) != 2 {
			t.Fatalf("got %d errors, want 2", len(agg.Errors))
		}
		if agg.Errors[0].Source != "ExploitDB" || agg.Errors[1].Source != "Google" {
			t.Errorf("errors not sorted by source: %+v", agg.Errors)
		}
	})

	t.Run("sorts higher CVSS score first within same severity", func(t *testing.T) {
		sources := []Source{
			&stubSource{
				name: "NVD",
				results: []Result{
					{Source: "NVD", Title: "lower", Severity: SeverityHigh, CVSSScore: 7.1},
					{Source: "NVD", Title: "higher", Severity: SeverityHigh, CVSSScore: 8.8},
				},
			},
		}
		agg := SearchAll(context.Background(), sources, "test", 10)
		if len(agg.Results) != 2 || agg.Results[0].Title != "higher" {
			t.Fatalf("expected higher CVSS first, got %+v", agg.Results)
		}
	})
}
