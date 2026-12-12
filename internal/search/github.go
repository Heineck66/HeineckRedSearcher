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

const defaultGitHubBaseURL = "https://api.github.com/search/repositories"

type GitHub struct {
	token   string
	baseURL string
	client  *http.Client
}

func NewGitHub(token string) *GitHub {
	return &GitHub{
		token:   token,
		baseURL: defaultGitHubBaseURL,
		client:  &http.Client{},
	}
}

func (g *GitHub) Name() string { return "GitHub" }

func (g *GitHub) Search(ctx context.Context, query string, maxResults int) ([]Result, error) {
	cleaned := strings.TrimSpace(strings.ReplaceAll(query, `"`, ""))
	if cleaned == "" {
		return nil, nil
	}

	limit := clampMaxResults(maxResults, 1, 100)

	var q string
	if IsCVE(cleaned) {
		q = strings.ToUpper(cleaned)
	} else {
		q = fmt.Sprintf(`"%s" (exploit OR poc OR cve)`, cleaned)
	}
	params := url.Values{}
	params.Set("q", q)
	params.Set("sort", "stars")
	params.Set("order", "desc")
	params.Set("per_page", strconv.Itoa(limit))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", userAgent)
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		// proceed
	case http.StatusUnauthorized:
		return nil, fmt.Errorf("unauthorized (HTTP 401). Check HRS_GITHUB_TOKEN")
	case http.StatusForbidden, http.StatusTooManyRequests:
		return nil, fmt.Errorf("rate limited (HTTP %d). Set HRS_GITHUB_TOKEN for higher limits", resp.StatusCode)
	case http.StatusUnprocessableEntity:
		return nil, fmt.Errorf("invalid query (HTTP 422)")
	default:
		return nil, fmt.Errorf("HTTP %d from GitHub API", resp.StatusCode)
	}

	var ghResp ghSearchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&ghResp); err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}

	results := make([]Result, 0, min(len(ghResp.Items), limit))
	for _, item := range ghResp.Items {
		if len(results) >= limit {
			break
		}
		results = append(results, Result{
			Source:      "GitHub",
			Title:       item.FullName,
			Description: item.Description,
			Severity:    SeverityUnknown,
			URL:         item.HTMLURL,
			CVEs:        extractCVEsFromText(item.FullName + " " + item.Description),
			Extra: map[string]string{
				"stars":    strconv.Itoa(item.Stars),
				"language": item.Language,
			},
		})
	}
	return results, nil
}

type ghSearchResponse struct {
	TotalCount int      `json:"total_count"`
	Items      []ghRepo `json:"items"`
}

type ghRepo struct {
	FullName    string `json:"full_name"`
	HTMLURL     string `json:"html_url"`
	Description string `json:"description"`
	Stars       int    `json:"stargazers_count"`
	Language    string `json:"language"`
}
