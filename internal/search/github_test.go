package search

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGitHubSearch(t *testing.T) {
	t.Run("sanitizes quotes, sets headers, and parses repos", func(t *testing.T) {
		var gotAuth, gotQuery, gotPerPage, gotUA string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAuth = r.Header.Get("Authorization")
			gotUA = r.Header.Get("User-Agent")
			gotQuery = r.URL.Query().Get("q")
			gotPerPage = r.URL.Query().Get("per_page")

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"total_count": 1,
				"items": [{
					"full_name": "attacker/apache-poc",
					"html_url": "https://github.com/attacker/apache-poc",
					"description": "PoC for CVE-2021-41773",
					"stargazers_count": 420,
					"language": "Python"
				}]
			}`))
		}))
		defer srv.Close()

		g := &GitHub{token: "test-token", baseURL: srv.URL, client: srv.Client()}
		results, err := g.Search(context.Background(), `"Apache" 2.4.49`, 200)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotAuth != "Bearer test-token" {
			t.Errorf("Authorization = %q, want Bearer test-token", gotAuth)
		}
		if gotUA == "" {
			t.Errorf("expected User-Agent header to be set")
		}
		if gotQuery != `"Apache 2.4.49" (exploit OR poc OR cve)` {
			t.Errorf("query = %q, want parenthesized OR query", gotQuery)
		}
		if gotPerPage != "100" {
			t.Errorf("per_page = %q, want 100 (clamped)", gotPerPage)
		}
		if len(results) != 1 {
			t.Fatalf("got %d results, want 1", len(results))
		}
		if len(results[0].CVEs) != 1 || results[0].CVEs[0] != "CVE-2021-41773" {
			t.Errorf("CVEs = %v, want [CVE-2021-41773]", results[0].CVEs)
		}
		if results[0].Extra["stars"] != "420" || results[0].Extra["language"] != "Python" {
			t.Errorf("unexpected extra: %+v", results[0].Extra)
		}
	})

	t.Run("queries CVE directly without OR noise", func(t *testing.T) {
		var gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotQuery = r.URL.Query().Get("q")
			_, _ = w.Write([]byte(`{"total_count":0,"items":[]}`))
		}))
		defer srv.Close()

		g := &GitHub{baseURL: srv.URL, client: srv.Client()}
		if _, err := g.Search(context.Background(), "cve-2021-41773", 5); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotQuery != "CVE-2021-41773" {
			t.Errorf("q = %q, want CVE-2021-41773", gotQuery)
		}
	})

	t.Run("handles error status codes", func(t *testing.T) {
		tests := []struct {
			name    string
			status  int
			wantErr string
		}{
			{"unauthorized 401", http.StatusUnauthorized, "unauthorized"},
			{"rate limit 403", http.StatusForbidden, "rate limited"},
			{"rate limit 429", http.StatusTooManyRequests, "rate limited"},
			{"invalid query 422", http.StatusUnprocessableEntity, "invalid query"},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
				}))
				defer srv.Close()

				g := &GitHub{baseURL: srv.URL, client: srv.Client()}
				_, err := g.Search(context.Background(), "test", 5)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})
}
