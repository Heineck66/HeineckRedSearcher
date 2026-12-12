package search

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevCacheTTL       = 12 * time.Hour
)

type KEV struct {
	feedURL   string
	cachePath string
	cacheTTL  time.Duration
	client    *http.Client
}

func NewKEV() *KEV {
	var cachePath string
	if dir, err := os.UserCacheDir(); err == nil {
		cachePath = filepath.Join(dir, "heineck-red-searcher", "cisa-kev.json")
	}
	return &KEV{
		feedURL:   defaultKEVFeedURL,
		cachePath: cachePath,
		cacheTTL:  kevCacheTTL,
		client:    &http.Client{},
	}
}

func (k *KEV) Name() string { return "CISA-KEV" }

func (k *KEV) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return nil, nil
	}

	limit := clampMaxResults(maxResults, 1, 1000)

	catalog, err := k.loadCatalog(ctx)
	if err != nil {
		return nil, err
	}

	isCVE := IsCVE(trimmed)
	cveTarget := strings.ToUpper(trimmed)
	tokens := strings.Fields(strings.ToLower(trimmed))

	results := make([]Result, 0, min(limit, 16))
	for _, v := range catalog.Vulnerabilities {
		if len(results) >= limit {
			break
		}
		if !matchesKEV(v, isCVE, cveTarget, tokens) {
			continue
		}

		title := v.CVEID
		if v.VulnerabilityName != "" {
			title = v.CVEID + ": " + truncateRunes(v.VulnerabilityName, 80)
		}

		extra := map[string]string{
			"vendor":     v.VendorProject,
			"product":    v.Product,
			"date_added": v.DateAdded,
		}
		if v.KnownRansomwareCampaignUse != "" {
			extra["ransomware"] = v.KnownRansomwareCampaignUse
		}

		results = append(results, Result{
			Source:      "CISA-KEV",
			Title:       title,
			Description: v.ShortDescription,
			Severity:    SeverityHigh,
			URL:         "https://nvd.nist.gov/vuln/detail/" + v.CVEID,
			CVEs:        []string{v.CVEID},
			Extra:       extra,
		})
	}
	return results, nil
}

func matchesKEV(v kevVulnerability, isCVE bool, cveTarget string, tokens []string) bool {
	if isCVE {
		return strings.EqualFold(v.CVEID, cveTarget)
	}
	haystack := strings.ToLower(strings.Join([]string{
		v.CVEID,
		v.VendorProject,
		v.Product,
		v.VulnerabilityName,
		v.ShortDescription,
	}, " "))
	for _, tok := range tokens {
		if !strings.Contains(haystack, tok) {
			return false
		}
	}
	return true
}

func (k *KEV) loadCatalog(ctx context.Context) (*kevCatalog, error) {
	if data, ok := k.readFreshCache(); ok {
		var cat kevCatalog
		if err := json.Unmarshal(data, &cat); err == nil && len(cat.Vulnerabilities) > 0 {
			return &cat, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from CISA KEV feed", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("reading CISA KEV feed: %w", err)
	}

	var cat kevCatalog
	if err := json.Unmarshal(data, &cat); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	k.writeCache(data)
	return &cat, nil
}

func (k *KEV) readFreshCache() ([]byte, bool) {
	if k.cachePath == "" {
		return nil, false
	}
	info, err := os.Stat(k.cachePath)
	if err != nil {
		return nil, false
	}
	ttl := k.cacheTTL
	if ttl <= 0 {
		ttl = kevCacheTTL
	}
	if time.Since(info.ModTime()) > ttl {
		return nil, false
	}
	data, err := os.ReadFile(k.cachePath)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (k *KEV) writeCache(data []byte) {
	if k.cachePath == "" {
		return
	}
	dir := filepath.Dir(k.cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(k.cachePath, data, 0o600)
}

type kevCatalog struct {
	CatalogVersion  string             `json:"catalogVersion"`
	Count           int                `json:"count"`
	Vulnerabilities []kevVulnerability `json:"vulnerabilities"`
}

type kevVulnerability struct {
	CVEID                      string `json:"cveID"`
	VendorProject              string `json:"vendorProject"`
	Product                    string `json:"product"`
	VulnerabilityName          string `json:"vulnerabilityName"`
	DateAdded                  string `json:"dateAdded"`
	ShortDescription           string `json:"shortDescription"`
	KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
}
