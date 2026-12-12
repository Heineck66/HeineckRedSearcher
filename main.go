package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Heineck66/HeineckRedSearcher/internal/config"
	"github.com/Heineck66/HeineckRedSearcher/internal/output"
	"github.com/Heineck66/HeineckRedSearcher/internal/search"
	"github.com/spf13/cobra"
)

var version = "0.2.0"

var (
	validSourceNames = []string{"exploitdb", "nvd", "github", "kev", "circl", "google"}
	freeSourceNames  = []string{"exploitdb", "nvd", "github", "kev", "circl"}
)

type searchOptions struct {
	sources    []string
	json       bool
	verbose    bool
	timeout    time.Duration
	maxResults int
}

type cveOptions struct {
	sources []string
	all     bool
	json    bool
	verbose bool
	timeout time.Duration
}

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:          "hrs",
		Short:        "HeineckRedSearcher — pentesting research tool",
		Long:         "Search multiple security sources for exploits, CVEs, and vulnerability data.",
		SilenceUsage: true,
	}

	sOpts := &searchOptions{}
	searchCmd := &cobra.Command{
		Use:   "search <query>",
		Short: "Search all sources for exploits and CVEs",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSearch(args, sOpts)
		},
	}
	searchCmd.Flags().StringSliceVarP(&sOpts.sources, "source", "s", nil, "sources to query (exploitdb,nvd,github,kev,circl,google,all-free)")
	searchCmd.Flags().BoolVar(&sOpts.json, "json", false, "output results as JSON")
	searchCmd.Flags().BoolVarP(&sOpts.verbose, "verbose", "v", false, "show full descriptions and metadata")
	searchCmd.Flags().DurationVarP(&sOpts.timeout, "timeout", "t", 30*time.Second, "search timeout")
	searchCmd.Flags().IntVarP(&sOpts.maxResults, "max-results", "n", 0, "max results per source (default from config)")

	cOpts := &cveOptions{}
	cveCmd := &cobra.Command{
		Use:   "cve <CVE-ID>",
		Short: "Look up a specific CVE across sources",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCVE(args[0], cOpts)
		},
	}
	cveCmd.Flags().StringSliceVarP(&cOpts.sources, "source", "s", nil, "sources to query (default: nvd; or use --all)")
	cveCmd.Flags().BoolVarP(&cOpts.all, "all", "a", false, "query all API-free sources (nvd,kev,circl,exploitdb,github)")
	cveCmd.Flags().BoolVar(&cOpts.json, "json", false, "output results as JSON")
	cveCmd.Flags().BoolVarP(&cOpts.verbose, "verbose", "v", true, "show full descriptions and metadata")
	cveCmd.Flags().DurationVarP(&cOpts.timeout, "timeout", "t", 15*time.Second, "lookup timeout")

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "hrs v%s\n", version)
		},
	}

	rootCmd.AddCommand(searchCmd, cveCmd, versionCmd)
	return rootCmd
}

func runSearch(args []string, opts *searchOptions) error {
	query := strings.TrimSpace(strings.Join(args, " "))
	if query == "" {
		return fmt.Errorf("search query cannot be empty")
	}
	if opts.timeout <= 0 {
		return fmt.Errorf("timeout must be positive")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	sources, err := buildSources(cfg, opts.sources)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return fmt.Errorf("no sources enabled")
	}

	maxResults := cfg.MaxResults
	if opts.maxResults > 0 {
		maxResults = opts.maxResults
	}

	return executeAndRender(sources, query, maxResults, opts.timeout,
		opts.json || strings.EqualFold(cfg.OutputFormat, "json"),
		opts.verbose || cfg.Verbose)
}

func runCVE(rawCVE string, opts *cveOptions) error {
	cveID := strings.ToUpper(strings.TrimSpace(rawCVE))
	if !search.IsCVE(cveID) {
		return fmt.Errorf("invalid CVE ID %q (expected format: CVE-YYYY-NNNN)", rawCVE)
	}
	if opts.timeout <= 0 {
		return fmt.Errorf("timeout must be positive")
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("config: %w", err)
	}

	filter := opts.sources
	if len(filter) == 0 {
		if opts.all {
			filter = []string{"nvd", "kev", "circl", "exploitdb", "github"}
		} else {
			filter = []string{"nvd"}
		}
	}

	sources, err := buildSources(cfg, filter)
	if err != nil {
		return err
	}
	if len(sources) == 0 {
		return fmt.Errorf("no sources enabled")
	}

	maxResults := 1
	if len(sources) > 1 {
		maxResults = cfg.MaxResults
	}

	return executeAndRender(sources, cveID, maxResults, opts.timeout,
		opts.json || strings.EqualFold(cfg.OutputFormat, "json"),
		opts.verbose)
}

func executeAndRender(sources []search.Source, query string, maxResults int, timeout time.Duration, asJSON, verbose bool) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, timeoutCancel := context.WithTimeout(ctx, timeout)
	defer timeoutCancel()

	agg := search.SearchAll(ctx, sources, query, maxResults)

	if asJSON {
		output.RenderErrors(agg.Errors)
		if err := output.RenderJSON(agg.Results); err != nil {
			return err
		}
	} else {
		output.RenderTable(agg.Results, verbose)
		output.RenderErrors(agg.Errors)
	}

	if len(agg.Results) == 0 && len(agg.Errors) == len(sources) {
		return fmt.Errorf("all %d source(s) failed", len(sources))
	}
	return nil
}

func buildSources(cfg *config.Config, filter []string) ([]search.Source, error) {
	all := map[string]search.Source{
		"exploitdb": search.NewExploitDB(),
		"nvd":       search.NewNVD(cfg.NVDAPIKey),
		"github":    search.NewGitHub(cfg.GitHubToken),
		"kev":       search.NewKEV(),
		"circl":     search.NewCIRCL(),
		"google":    search.NewGoogle(cfg.GoogleAPIKey, cfg.GoogleCSEID),
	}

	if len(filter) == 0 {
		filter = cfg.DefaultSources
	}

	expanded := expandSourceAliases(filter)

	var (
		sources []search.Source
		unknown []string
		seen    = make(map[string]struct{}, len(expanded))
	)
	for _, name := range expanded {
		if _, dup := seen[name]; dup {
			continue
		}
		src, ok := all[name]
		if !ok {
			unknown = append(unknown, name)
			continue
		}
		seen[name] = struct{}{}
		sources = append(sources, src)
	}

	if len(unknown) > 0 {
		return nil, fmt.Errorf("unknown source(s): %s (valid: %s, all-free)",
			strings.Join(unknown, ", "), strings.Join(validSourceNames, ", "))
	}
	return sources, nil
}

func expandSourceAliases(filter []string) []string {
	out := make([]string, 0, len(filter))
	for _, raw := range filter {
		name := strings.ToLower(strings.TrimSpace(raw))
		if name == "" {
			continue
		}
		if name == "all-free" {
			out = append(out, freeSourceNames...)
			continue
		}
		out = append(out, name)
	}
	return out
}
