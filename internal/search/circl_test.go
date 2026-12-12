package search

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCIRCLSearch(t *testing.T) {
	t.Run("CVE lookup parses CVE 5.0 with ADP CVSS score", func(t *testing.T) {
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			_, _ = w.Write([]byte(`{
				"cveMetadata": {"cveId": "CVE-2021-41773"},
				"containers": {
					"cna": {
						"title": "Path traversal in Apache HTTP Server 2.4.49",
						"descriptions": [{"lang": "en", "value": "A flaw was found in path normalization."}]
					},
					"adp": [{
						"metrics": [{"cvssV3_1": {"baseScore": 7.5}}]
					}]
				}
			}`))
		}))
		defer srv.Close()

		c := &CIRCL{baseURL: srv.URL, client: srv.Client()}
		res, err := c.Search(context.Background(), "cve-2021-41773", 5)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotPath != "/api/cve/CVE-2021-41773" {
			t.Errorf("path = %q", gotPath)
		}
		if len(res) != 1 {
			t.Fatalf("got %d results, want 1", len(res))
		}
		if res[0].Severity != SeverityHigh || res[0].CVSSScore != 7.5 {
			t.Errorf("severity=%v score=%v, want HIGH/7.5", res[0].Severity, res[0].CVSSScore)
		}
		if res[0].URL != "https://cve.circl.lu/cve/CVE-2021-41773" {
			t.Errorf("URL = %q", res[0].URL)
		}
	})

	t.Run("vendor/product search deduplicates and filters extra tokens", func(t *testing.T) {
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			_, _ = w.Write([]byte(`{
				"results": {
					"fkie_nvd": [
						["k1", {
							"id": "CVE-2021-41773",
							"descriptions": [{"lang": "en", "value": "Apache HTTP Server 2.4.49 path traversal"}],
							"metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]}
						}],
						["k2", {
							"id": "CVE-2024-99999",
							"descriptions": [{"lang": "en", "value": "Unrelated 2.4.59 issue"}],
							"metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 5.3}}]}
						}]
					],
					"cvelistv5": [
						["k3", {
							"cveMetadata": {"cveId": "CVE-2021-41773"},
							"containers": {"cna": {"descriptions": [{"lang": "en", "value": "duplicate"}]}}
						}]
					]
				}
			}`))
		}))
		defer srv.Close()

		c := &CIRCL{baseURL: srv.URL, client: srv.Client()}
		res, err := c.Search(context.Background(), "apache/http_server 2.4.49", 10)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if gotPath != "/api/search/apache/http_server" {
			t.Errorf("path = %q, want /api/search/apache/http_server", gotPath)
		}
		if len(res) != 1 || res[0].CVEs[0] != "CVE-2021-41773" {
			t.Fatalf("unexpected results: %+v", res)
		}
	})

	t.Run("skips non-vendor/product version queries cleanly", func(t *testing.T) {
		c := NewCIRCL()
		res, err := c.Search(context.Background(), "Apache 2.4.49", 10)
		if err != nil || len(res) != 0 {
			t.Fatalf("got (%v, %v), want (nil, nil)", res, err)
		}
	})
}
