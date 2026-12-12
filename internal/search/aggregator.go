package search

import (
	"context"
	"sort"
	"sync"
)

type SourceError struct {
	Source string
	Err    error
}

type AggregatedResults struct {
	Results []Result
	Errors  []SourceError
}

func SearchAll(ctx context.Context, sources []Source, query string, maxResults int) AggregatedResults {
	if maxResults <= 0 {
		maxResults = DefaultMaxResults
	}

	var (
		mu      sync.Mutex
		results []Result
		srcErrs []SourceError
		wg      sync.WaitGroup
	)

	for _, src := range sources {
		wg.Add(1)
		go func(s Source) {
			defer wg.Done()
			r, err := s.Search(ctx, query, maxResults)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				srcErrs = append(srcErrs, SourceError{Source: s.Name(), Err: err})
				return
			}
			if len(r) > maxResults {
				r = r[:maxResults]
			}
			results = append(results, r...)
		}(src)
	}

	wg.Wait()

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Severity != results[j].Severity {
			return results[i].Severity > results[j].Severity
		}
		if results[i].CVSSScore != results[j].CVSSScore {
			return results[i].CVSSScore > results[j].CVSSScore
		}
		if results[i].Source != results[j].Source {
			return results[i].Source < results[j].Source
		}
		return results[i].Title < results[j].Title
	})

	sort.SliceStable(srcErrs, func(i, j int) bool {
		return srcErrs[i].Source < srcErrs[j].Source
	})

	return AggregatedResults{Results: results, Errors: srcErrs}
}
