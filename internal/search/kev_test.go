package search

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestKEVSearch(t *testing.T) {
	const sampleFeed = `{
		"catalogVersion": "2026.12.11",
		"count": 2,
		"vulnerabilities": [
			{
				"cveID": "CVE-2021-41773",
				"vendorProject": "Apache",
				"product": "HTTP Server",
				"vulnerabilityName": "Apache HTTP Server Path Traversal",
				"dateAdded": "2021-11-03",
				"shortDescription": "Path traversal and file disclosure in Apache HTTP Server 2.4.49.",
				"knownRansomwareCampaignUse": "Unknown"
			},
			{
				"cveID": "CVE-2021-44228",
				"vendorProject": "Apache",
				"product": "Log4j2",
				"vulnerabilityName": "Apache Log4j2 Remote Code Execution",
				"dateAdded": "2021-12-10",
				"shortDescription": "JNDI injection leading to RCE.",
				"knownRansomwareCampaignUse": "Known"
			}
		]
	}`

	t.Run("matches keywords, exact CVE, and uses local cache", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = w.Write([]byte(sampleFeed))
		}))
		defer srv.Close()

		k := &KEV{
			feedURL:   srv.URL,
			cachePath: filepath.Join(t.TempDir(), "cisa-kev.json"),
			cacheTTL:  time.Hour,
			client:    srv.Client(),
		}

		res, err := k.Search(context.Background(), "Apache 2.4.49", 10)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(res) != 1 || res[0].CVEs[0] != "CVE-2021-41773" {
			t.Fatalf("unexpected results: %+v", res)
		}
		if res[0].Severity != SeverityHigh {
			t.Errorf("Severity = %v, want HIGH", res[0].Severity)
		}

		// Second call should hit cache, not the HTTP server.
		cveRes, err := k.Search(context.Background(), "cve-2021-44228", 10)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(cveRes) != 1 || cveRes[0].Extra["ransomware"] != "Known" {
			t.Fatalf("unexpected CVE results: %+v", cveRes)
		}
		if hits.Load() != 1 {
			t.Errorf("server hits = %d, want 1 (cached)", hits.Load())
		}
	})

	t.Run("returns error on non-200 response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		k := &KEV{feedURL: srv.URL, client: srv.Client()}
		if _, err := k.Search(context.Background(), "Apache", 5); err == nil {
			t.Fatal("expected error for HTTP 503, got nil")
		}
	})
}
