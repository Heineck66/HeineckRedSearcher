package search

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNVDSearch(t *testing.T) {
	t.Run("sends apiKey in header not query param and parses CVSS v4/v3.1", func(t *testing.T) {
		var gotHeaderKey, gotQueryKey, gotCVEID, gotKeyword, gotPerPage string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotHeaderKey = r.Header.Get("apiKey")
			gotQueryKey = r.URL.Query().Get("apiKey")
			gotCVEID = r.URL.Query().Get("cveId")
			gotKeyword = r.URL.Query().Get("keywordSearch")
			gotPerPage = r.URL.Query().Get("resultsPerPage")

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"totalResults": 1,
				"vulnerabilities": [{
					"cve": {
						"id": "CVE-2021-41773",
						"descriptions": [
							{"lang": "es", "value": "Descripción"},
							{"lang": "en", "value": "A flaw was found in path normalization in Apache HTTP Server 2.4.49."}
						],
						"metrics": {
							"cvssMetricV31": [
								{"type": "Secondary", "cvssData": {"baseScore": 5.0}},
								{"type": "Primary", "cvssData": {"baseScore": 7.5}}
							]
						}
					}
				}]
			}`))
		}))
		defer srv.Close()

		n := &NVD{apiKey: "secret-key", baseURL: srv.URL, client: srv.Client()}
		results, err := n.Search(context.Background(), "Apache 2.4.49", 10)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotHeaderKey != "secret-key" {
			t.Errorf("apiKey header = %q, want %q", gotHeaderKey, "secret-key")
		}
		if gotQueryKey != "" {
			t.Errorf("apiKey leaked in query param: %q", gotQueryKey)
		}
		if gotCVEID != "" {
			t.Errorf("unexpected cveId = %q", gotCVEID)
		}
		if gotKeyword != "Apache 2.4.49" || gotPerPage != "10" {
			t.Errorf("params keyword=%q resultsPerPage=%q", gotKeyword, gotPerPage)
		}
		if len(results) != 1 {
			t.Fatalf("got %d results, want 1", len(results))
		}
		if results[0].Severity != SeverityHigh || results[0].CVSSScore != 7.5 {
			t.Errorf("severity=%v score=%v, want HIGH/7.5", results[0].Severity, results[0].CVSSScore)
		}
		if results[0].URL != "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" {
			t.Errorf("unexpected URL: %q", results[0].URL)
		}
	})

	t.Run("detects CVE ID and normalizes uppercase", func(t *testing.T) {
		var gotCVEID string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotCVEID = r.URL.Query().Get("cveId")
			_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
		}))
		defer srv.Close()

		n := &NVD{baseURL: srv.URL, client: srv.Client()}
		if _, err := n.Search(context.Background(), "cve-2021-41773", 5); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotCVEID != "CVE-2021-41773" {
			t.Errorf("cveId = %q, want CVE-2021-41773", gotCVEID)
		}
	})

	t.Run("handles HTTP error statuses", func(t *testing.T) {
		tests := []struct {
			name    string
			status  int
			apiKey  string
			wantErr string
		}{
			{"rate limit 403", http.StatusForbidden, "", "rate limited"},
			{"rate limit 429", http.StatusTooManyRequests, "", "rate limited"},
			{"invalid key 404", http.StatusNotFound, "bad-key", "HRS_NVD_API_KEY"},
			{"server error 500", http.StatusInternalServerError, "", "HTTP 500"},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(tc.status)
				}))
				defer srv.Close()

				n := &NVD{apiKey: tc.apiKey, baseURL: srv.URL, client: srv.Client()}
				_, err := n.Search(context.Background(), "test", 5)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("err = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})
}

func TestExtractCVSS(t *testing.T) {
	tests := []struct {
		name      string
		metrics   nvdMetrics
		wantScore float64
		wantSev   Severity
	}{
		{
			name: "prefers CVSS v4.0 primary",
			metrics: nvdMetrics{
				CVSSV40: []nvdCVSSMetric{{Type: "Primary", CVSSData: nvdCVSSData{BaseScore: 9.3}}},
				CVSSV31: []nvdCVSSMetric{{Type: "Primary", CVSSData: nvdCVSSData{BaseScore: 7.5}}},
			},
			wantScore: 9.3,
			wantSev:   SeverityCritical,
		},
		{
			name: "falls back to CVSS v2",
			metrics: nvdMetrics{
				CVSSV2: []nvdCVSSMetric{{Type: "Primary", CVSSData: nvdCVSSData{BaseScore: 5.0}}},
			},
			wantScore: 5.0,
			wantSev:   SeverityMedium,
		},
		{
			name:      "empty metrics",
			metrics:   nvdMetrics{},
			wantScore: 0,
			wantSev:   SeverityUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			score, sev := extractCVSS(tc.metrics)
			if score != tc.wantScore || sev != tc.wantSev {
				t.Errorf("extractCVSS() = (%v, %v), want (%v, %v)", score, sev, tc.wantScore, tc.wantSev)
			}
		})
	}
}
