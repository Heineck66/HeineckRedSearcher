package search

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const defaultNVDBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type NVD struct {
	apiKey  string
	baseURL string
	client  *http.Client
}

func NewNVD(apiKey string) *NVD {
	return &NVD{
		apiKey:  apiKey,
		baseURL: defaultNVDBaseURL,
		client:  &http.Client{},
	}
}

func (n *NVD) Name() string { return "NVD" }

func (n *NVD) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, nil
	}

	limit := clampMaxResults(maxResults, 1, 2000)

	params := url.Values{}
	if IsCVE(query) {
		params.Set("cveId", strings.ToUpper(query))
	} else {
		params.Set("keywordSearch", query)
		params.Set("resultsPerPage", strconv.Itoa(limit))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.baseURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	if n.apiKey != "" {
		req.Header.Set("apiKey", n.apiKey)
	}

	resp, err := n.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// proceed
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, fmt.Errorf("rate limited (HTTP %d). Set HRS_NVD_API_KEY for higher limits", resp.StatusCode)
	case http.StatusNotFound:
		if n.apiKey != "" {
			return nil, fmt.Errorf("HTTP 404 from NVD API (check HRS_NVD_API_KEY)")
		}
		return nil, nil
	default:
		return nil, fmt.Errorf("HTTP %d from NVD API", resp.StatusCode)
	}

	var nvdResp nvdResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&nvdResp); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	results := make([]Result, 0, min(len(nvdResp.Vulnerabilities), limit))
	for _, v := range nvdResp.Vulnerabilities {
		if len(results) >= limit {
			break
		}
		cve := v.CVE
		desc := englishDesc(cve.Descriptions)
		score, sev := extractCVSS(cve.Metrics)

		title := cve.ID
		if desc != "" {
			title = cve.ID + ": " + truncateRunes(desc, 80)
		}

		results = append(results, Result{
			Source:      "NVD",
			Title:       title,
			Description: desc,
			Severity:    sev,
			CVSSScore:   score,
			URL:         "https://nvd.nist.gov/vuln/detail/" + cve.ID,
			CVEs:        []string{cve.ID},
		})
	}
	return results, nil
}

func englishDesc(descs []nvdDesc) string {
	for _, d := range descs {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

func extractCVSS(m nvdMetrics) (float64, Severity) {
	for _, group := range [][]nvdCVSSMetric{m.CVSSV40, m.CVSSV31, m.CVSSV30, m.CVSSV2} {
		for _, metric := range group {
			if metric.Type == "Primary" {
				return metric.CVSSData.BaseScore, SeverityFromCVSS(metric.CVSSData.BaseScore)
			}
		}
		if len(group) > 0 {
			return group[0].CVSSData.BaseScore, SeverityFromCVSS(group[0].CVSSData.BaseScore)
		}
	}
	return 0, SeverityUnknown
}

type nvdResponse struct {
	TotalResults    int       `json:"totalResults"`
	Vulnerabilities []nvdVuln `json:"vulnerabilities"`
}

type nvdVuln struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID           string     `json:"id"`
	Descriptions []nvdDesc  `json:"descriptions"`
	Metrics      nvdMetrics `json:"metrics"`
	References   []nvdRef   `json:"references"`
}

type nvdDesc struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetrics struct {
	CVSSV40 []nvdCVSSMetric `json:"cvssMetricV40"`
	CVSSV31 []nvdCVSSMetric `json:"cvssMetricV31"`
	CVSSV30 []nvdCVSSMetric `json:"cvssMetricV30"`
	CVSSV2  []nvdCVSSMetric `json:"cvssMetricV2"`
}

type nvdCVSSMetric struct {
	Type     string      `json:"type"`
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdRef struct {
	URL string `json:"url"`
}
