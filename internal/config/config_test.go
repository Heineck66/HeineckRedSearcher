package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadFromDir(t *testing.T) {
	origGHFn := ghAuthTokenFn
	t.Cleanup(func() { ghAuthTokenFn = origGHFn })
	ghAuthTokenFn = func() string { return "" }

	t.Run("defaults when no config file exists", func(t *testing.T) {
		t.Setenv("GH_TOKEN", "")
		t.Setenv("GITHUB_TOKEN", "")
		tmp := t.TempDir()
		cfg, err := loadFromDir(tmp)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		wantSources := []string{"exploitdb", "nvd", "github", "kev", "google"}
		if !reflect.DeepEqual(cfg.DefaultSources, wantSources) {
			t.Errorf("DefaultSources = %v, want %v", cfg.DefaultSources, wantSources)
		}
		if cfg.OutputFormat != "table" {
			t.Errorf("OutputFormat = %q, want %q", cfg.OutputFormat, "table")
		}
		if cfg.MaxResults != 15 {
			t.Errorf("MaxResults = %d, want 15", cfg.MaxResults)
		}
		if cfg.Verbose {
			t.Errorf("Verbose = true, want false")
		}
	})

	t.Run("falls back to GH_TOKEN, GITHUB_TOKEN, and gh CLI", func(t *testing.T) {
		t.Run("GH_TOKEN", func(t *testing.T) {
			t.Setenv("GH_TOKEN", "from-gh-env")
			t.Setenv("GITHUB_TOKEN", "from-github-env")
			cfg, err := loadFromDir(t.TempDir())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.GitHubToken != "from-gh-env" {
				t.Errorf("GitHubToken = %q, want from-gh-env", cfg.GitHubToken)
			}
		})

		t.Run("GITHUB_TOKEN", func(t *testing.T) {
			t.Setenv("GH_TOKEN", "")
			t.Setenv("GITHUB_TOKEN", "from-github-env")
			cfg, err := loadFromDir(t.TempDir())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.GitHubToken != "from-github-env" {
				t.Errorf("GitHubToken = %q, want from-github-env", cfg.GitHubToken)
			}
		})

		t.Run("gh auth token fallback", func(t *testing.T) {
			t.Setenv("GH_TOKEN", "")
			t.Setenv("GITHUB_TOKEN", "")
			ghAuthTokenFn = func() string { return "from-gh-cli" }
			defer func() { ghAuthTokenFn = func() string { return "" } }()

			cfg, err := loadFromDir(t.TempDir())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.GitHubToken != "from-gh-cli" {
				t.Errorf("GitHubToken = %q, want from-gh-cli", cfg.GitHubToken)
			}
		})
	})

	t.Run("env vars work without config file", func(t *testing.T) {
		t.Setenv("HRS_NVD_API_KEY", "nvd-secret")
		t.Setenv("HRS_GITHUB_TOKEN", "gh-secret")
		t.Setenv("HRS_GOOGLE_API_KEY", "google-secret")
		t.Setenv("HRS_GOOGLE_CSE_ID", "cse-123")
		t.Setenv("HRS_MAX_RESULTS_PER_SOURCE", "25")
		t.Setenv("HRS_OUTPUT_FORMAT", "json")
		t.Setenv("HRS_VERBOSE", "true")

		cfg, err := loadFromDir(t.TempDir())
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if cfg.NVDAPIKey != "nvd-secret" {
			t.Errorf("NVDAPIKey = %q, want %q", cfg.NVDAPIKey, "nvd-secret")
		}
		if cfg.GitHubToken != "gh-secret" {
			t.Errorf("GitHubToken = %q, want %q", cfg.GitHubToken, "gh-secret")
		}
		if cfg.GoogleAPIKey != "google-secret" {
			t.Errorf("GoogleAPIKey = %q, want %q", cfg.GoogleAPIKey, "google-secret")
		}
		if cfg.GoogleCSEID != "cse-123" {
			t.Errorf("GoogleCSEID = %q, want %q", cfg.GoogleCSEID, "cse-123")
		}
		if cfg.MaxResults != 25 {
			t.Errorf("MaxResults = %d, want 25", cfg.MaxResults)
		}
		if cfg.OutputFormat != "json" {
			t.Errorf("OutputFormat = %q, want %q", cfg.OutputFormat, "json")
		}
		if !cfg.Verbose {
			t.Errorf("Verbose = false, want true")
		}
	})

	t.Run("env vars override yaml file", func(t *testing.T) {
		tmp := t.TempDir()
		yaml := `
nvd_api_key: "from-file"
github_token: "gh-from-file"
max_results_per_source: 7
default_sources:
  - nvd
  - github
`
		if err := os.WriteFile(filepath.Join(tmp, "config.yaml"), []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HRS_NVD_API_KEY", "from-env")

		cfg, err := loadFromDir(tmp)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.NVDAPIKey != "from-env" {
			t.Errorf("NVDAPIKey = %q, want %q", cfg.NVDAPIKey, "from-env")
		}
		if cfg.GitHubToken != "gh-from-file" {
			t.Errorf("GitHubToken = %q, want %q", cfg.GitHubToken, "gh-from-file")
		}
		if cfg.MaxResults != 7 {
			t.Errorf("MaxResults = %d, want 7", cfg.MaxResults)
		}
		wantSources := []string{"nvd", "github"}
		if !reflect.DeepEqual(cfg.DefaultSources, wantSources) {
			t.Errorf("DefaultSources = %v, want %v", cfg.DefaultSources, wantSources)
		}
	})

	t.Run("invalid yaml returns error", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "config.yaml"), []byte(":::invalid: [yaml"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadFromDir(tmp); err == nil {
			t.Fatal("expected error for malformed YAML, got nil")
		}
	})

	t.Run("non-positive max_results falls back to default", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "config.yaml"), []byte("max_results_per_source: 0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := loadFromDir(tmp)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.MaxResults != 15 {
			t.Errorf("MaxResults = %d, want 15", cfg.MaxResults)
		}
	})
}
