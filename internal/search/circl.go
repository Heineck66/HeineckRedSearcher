package search

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

const defaultCIRCLBaseURL = "https://cve.circl.lu"

type CIRCL struct {
	baseURL string
	client  *http.Client
}

func NewCIRCL() *CIRCL {
	return &CIRCL{
		baseURL: defaultCIRCLBaseURL,
		client:  &http.Client{},
	}
}

func (c *CIRCL) Name() string { return "CIRCL" }

func (c *CIRCL) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return nil, nil
	}

	limit := clampMaxResults(maxResults, 1, 200)

	if IsCVE(trimmed) {
		return c.lookupCVE(ctx, strings.ToUpper(trimmed))
	}

	vendor, product, filterTokens, ok := parseVendorProduct(trimmed)
	if !ok {
		return nil, nil
	}
	return c.searchVendorProduct(ctx, vendor, product, filterTokens, limit)
}

func (c *CIRCL) lookupCVE(ctx context.Context, cveID string) ([]Result, error) {
	endpoint := strings.TrimRight(c.baseURL, "/") + "/api/cve/" + url.PathEscape(cveID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from CIRCL API", resp.StatusCode)
	}

	var rec circlCVE5Record
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&rec); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	res, ok := rec.toResult()
	if !ok {
		return nil, nil
	}
	return []Result{res}, nil
}

func (c *CIRCL) searchVendorProduct(ctx context.Context, vendor, product string, filterTokens []string, limit int) ([]Result, error) {
	endpoint := strings.TrimRight(c.baseURL, "/") + "/api/search/" +
		url.PathEscape(vendor) + "/" + url.PathEscape(product)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from CIRCL API", resp.StatusCode)
	}

	var sr circlSearchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&sr); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	seen := make(map[string]struct{})
	results := make([]Result, 0, min(limit, 16))

	addResult := func(r Result) {
		if len(results) >= limit || len(r.CVEs) == 0 {
			return
		}
		id := strings.ToUpper(r.CVEs[0])
		if _, dup := seen[id]; dup {
			return
		}
		if !matchesFilterTokens(r, filterTokens) {
			return
		}
		seen[id] = struct{}{}
		results = append(results, r)
	}

	for _, group := range [][]json.RawMessage{sr.Results.NVD, sr.Results.FKIENVD} {
		for _, rawPair := range group {
			if len(results) >= limit {
				return results, nil
			}
			var pair [2]json.RawMessage
			if err := json.Unmarshal(rawPair, &pair); err != nil {
				continue
			}
			var cve nvdCVE
			if err := json.Unmarshal(pair[1], &cve); err != nil || cve.ID == "" {
				continue
			}
			desc := englishDesc(cve.Descriptions)
			score, sev := extractCVSS(cve.Metrics)
			title := cve.ID
			if desc != "" {
				title = cve.ID + ": " + truncateRunes(desc, 80)
			}
			addResult(Result{
				Source:      "CIRCL",
				Title:       title,
				Description: desc,
				Severity:    sev,
				CVSSScore:   score,
				URL:         "https://cve.circl.lu/cve/" + cve.ID,
				CVEs:        []string{cve.ID},
			})
		}
	}

	for _, rawPair := range sr.Results.CVEListV5 {
		if len(results) >= limit {
			return results, nil
		}
		var pair [2]json.RawMessage
		if err := json.Unmarshal(rawPair, &pair); err != nil {
			continue
		}
		var rec circlCVE5Record
		if err := json.Unmarshal(pair[1], &rec); err != nil {
			continue
		}
		if res, ok := rec.toResult(); ok {
			addResult(res)
		}
	}

	return results, nil
}

func parseVendorProduct(query string) (vendor, product string, filterTokens []string, ok bool) {
	if strings.Contains(query, "/") {
		fields := strings.Fields(query)
		parts := strings.SplitN(fields[0], "/", 2)
		v := strings.ToLower(strings.TrimSpace(parts[0]))
		p := strings.ToLower(strings.TrimSpace(parts[1]))
		if v == "" || p == "" {
			return "", "", nil, false
		}
		return v, p, lowercaseSlice(fields[1:]), true
	}

	fields := strings.Fields(query)
	if len(fields) < 2 {
		return "", "", nil, false
	}
	// Avoid sending a bare version number (e.g. "Apache 2.4.49") as the product slug.
	if startsWithDigit(fields[1]) {
		return "", "", nil, false
	}
	return strings.ToLower(fields[0]), strings.ToLower(fields[1]), lowercaseSlice(fields[2:]), true
}

func startsWithDigit(s string) bool {
	for _, r := range s {
		return unicode.IsDigit(r)
	}
	return false
}

func lowercaseSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func matchesFilterTokens(r Result, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	haystack := strings.ToLower(r.Title + " " + r.Description)
	for _, tok := range tokens {
		if !strings.Contains(haystack, tok) {
			return false
		}
	}
	return true
}

func (r circlCVE5Record) toResult() (Result, bool) {
	id := strings.TrimSpace(r.CVEMetadata.CVEID)
	if id == "" {
		return Result{}, false
	}

	desc := englishDesc(r.Containers.CNA.Descriptions)
	score, sev := r.extractCVSS()

	headline := strings.TrimSpace(r.Containers.CNA.Title)
	if headline == "" {
		headline = desc
	}
	title := id
	if headline != "" {
		title = id + ": " + truncateRunes(headline, 80)
	}

	return Result{
		Source:      "CIRCL",
		Title:       title,
		Description: desc,
		Severity:    sev,
		CVSSScore:   score,
		URL:         "https://cve.circl.lu/cve/" + id,
		CVEs:        []string{id},
	}, true
}

func (r circlCVE5Record) extractCVSS() (float64, Severity) {
	allMetrics := make([]circlMetric, 0, len(r.Containers.CNA.Metrics))
	allMetrics = append(allMetrics, r.Containers.CNA.Metrics...)
	for _, adp := range r.Containers.ADP {
		allMetrics = append(allMetrics, adp.Metrics...)
	}

	pick := func(extract func(m circlMetric) *circlCVSSObj) (float64, bool) {
		for _, m := range allMetrics {
			if obj := extract(m); obj != nil && obj.BaseScore > 0 {
				return obj.BaseScore, true
			}
		}
		return 0, false
	}

	for _, fn := range []func(circlMetric) *circlCVSSObj{
		func(m circlMetric) *circlCVSSObj { return m.CVSSV40 },
		func(m circlMetric) *circlCVSSObj { return m.CVSSV31 },
		func(m circlMetric) *circlCVSSObj { return m.CVSSV30 },
		func(m circlMetric) *circlCVSSObj { return m.CVSSV20 },
	} {
		if score, ok := pick(fn); ok {
			return score, SeverityFromCVSS(score)
		}
	}
	return 0, SeverityUnknown
}

type circlSearchResponse struct {
	Results struct {
		NVD       []json.RawMessage `json:"nvd"`
		FKIENVD   []json.RawMessage `json:"fkie_nvd"`
		CVEListV5 []json.RawMessage `json:"cvelistv5"`
	} `json:"results"`
}

type circlCVE5Record struct {
	CVEMetadata struct {
		CVEID string `json:"cveId"`
	} `json:"cveMetadata"`
	Containers struct {
		CNA struct {
			Title        string        `json:"title"`
			Descriptions []nvdDesc     `json:"descriptions"`
			Metrics      []circlMetric `json:"metrics"`
		} `json:"cna"`
		ADP []struct {
			Metrics []circlMetric `json:"metrics"`
		} `json:"adp"`
	} `json:"containers"`
}

type circlMetric struct {
	CVSSV40 *circlCVSSObj `json:"cvssV4_0"`
	CVSSV31 *circlCVSSObj `json:"cvssV3_1"`
	CVSSV30 *circlCVSSObj `json:"cvssV3_0"`
	CVSSV20 *circlCVSSObj `json:"cvssV2_0"`
}

type circlCVSSObj struct {
	BaseScore float64 `json:"baseScore"`
}
