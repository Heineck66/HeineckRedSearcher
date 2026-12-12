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

const defaultGoogleBaseURL = "https://www.googleapis.com/customsearch/v1"

type Google struct {
	apiKey  string
	cseID   string
	baseURL string
	client  *http.Client
}

func NewGoogle(apiKey, cseID string) *Google {
	return &Google{
		apiKey:  apiKey,
		cseID:   cseID,
		baseURL: defaultGoogleBaseURL,
		client:  &http.Client{},
	}
}

func (g *Google) Name() string { return "Google" }

func (g *Google) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	if g.apiKey == "" || g.cseID == "" {
		return nil, fmt.Errorf("requires HRS_GOOGLE_API_KEY and HRS_GOOGLE_CSE_ID. See README for setup")
	}

	cleaned := strings.TrimSpace(strings.ReplaceAll(query, `"`, ""))
	if cleaned == "" {
		return nil, nil
	}

	// Google Custom Search API restricts num to 1..10.
	limit := clampMaxResults(maxResults, 1, 10)

	var dork string
	if IsCVE(cleaned) {
		dork = fmt.Sprintf(`"%s" (exploit OR poc OR writeup)`, strings.ToUpper(cleaned))
	} else {
		dork = fmt.Sprintf(`"%s" (exploit OR poc OR CVE)`, cleaned)
	}
	params := url.Values{}
	params.Set("key", g.apiKey)
	params.Set("cx", g.cseID)
	params.Set("q", dork)
	params.Set("num", strconv.Itoa(limit))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// proceed
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, fmt.Errorf("API quota exceeded or invalid key (HTTP %d)", resp.StatusCode)
	default:
		return nil, fmt.Errorf("HTTP %d from Google Custom Search API", resp.StatusCode)
	}

	var gResp googleResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&gResp); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	results := make([]Result, 0, min(len(gResp.Items), limit))
	for _, item := range gResp.Items {
		if len(results) >= limit {
			break
		}
		results = append(results, Result{
			Source:      "Google",
			Title:       truncateRunes(item.Title, 80),
			Description: item.Snippet,
			Severity:    SeverityUnknown,
			URL:         item.Link,
		})
	}
	return results, nil
}

type googleResponse struct {
	Items []googleItem `json:"items"`
}

type googleItem struct {
	Title   string `json:"title"`
	Link    string `json:"link"`
	Snippet string `json:"snippet"`
}
