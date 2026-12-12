package search

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGoogleSearch(t *testing.T) {
	t.Run("requires api key and cse id", func(t *testing.T) {
		g := NewGoogle("", "")
		_, err := g.Search(context.Background(), "Apache", 5)
		if err == nil || !strings.Contains(err.Error(), "HRS_GOOGLE_API_KEY") {
			t.Errorf("err = %v, want missing credentials error", err)
		}
	})

	t.Run("clamps num to 10 and parses items", func(t *testing.T) {
		var gotNum, gotQuery string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotNum = r.URL.Query().Get("num")
			gotQuery = r.URL.Query().Get("q")
			_, _ = w.Write([]byte(`{
				"items": [{
					"title": "Apache 2.4.49 Exploit — Path Traversal",
					"link": "https://example.com/exploit",
					"snippet": "Detailed writeup"
				}]
			}`))
		}))
		defer srv.Close()

		g := &Google{apiKey: "k", cseID: "cx", baseURL: srv.URL, client: srv.Client()}
		results, err := g.Search(context.Background(), `"Apache" 2.4.49`, 25)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotNum != "10" {
			t.Errorf("num = %q, want 10 (clamped)", gotNum)
		}
		if gotQuery != `"Apache 2.4.49" (exploit OR poc OR CVE)` {
			t.Errorf("q = %q, want parenthesized dork", gotQuery)
		}
		if len(results) != 1 || results[0].URL != "https://example.com/exploit" {
			t.Errorf("unexpected results: %+v", results)
		}
	})

	t.Run("handles quota errors", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			g := &Google{apiKey: "k", cseID: "cx", baseURL: srv.URL, client: srv.Client()}
			_, err := g.Search(context.Background(), "test", 5)
			srv.Close()
			if err == nil || !strings.Contains(err.Error(), "quota") {
				t.Errorf("status %d: err = %v, want quota error", status, err)
			}
		}
	})
}
