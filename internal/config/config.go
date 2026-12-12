package config

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// ghAuthTokenFn resolves a GitHub token from the gh CLI when no explicit token is configured.
// Overridable in tests.
var ghAuthTokenFn = readGHAuthToken

type Config struct {
	NVDAPIKey      string   `mapstructure:"nvd_api_key"`
	GitHubToken    string   `mapstructure:"github_token"`
	GoogleAPIKey   string   `mapstructure:"google_api_key"`
	GoogleCSEID    string   `mapstructure:"google_cse_id"`
	DefaultSources []string `mapstructure:"default_sources"`
	OutputFormat   string   `mapstructure:"output_format"`
	Verbose        bool     `mapstructure:"verbose"`
	MaxResults     int      `mapstructure:"max_results_per_source"`
}

func Load() (*Config, error) {
	home, err := os.UserHomeDir()
	var cfgDir string
	if err == nil {
		cfgDir = filepath.Join(home, ".config", "heineck-red-searcher")
	}
	return loadFromDir(cfgDir)
}

func loadFromDir(cfgDir string) (*Config, error) {
	v := viper.New()

	v.SetDefault("nvd_api_key", "")
	v.SetDefault("github_token", "")
	v.SetDefault("google_api_key", "")
	v.SetDefault("google_cse_id", "")
	v.SetDefault("default_sources", []string{"exploitdb", "nvd", "github", "kev", "google"})
	v.SetDefault("output_format", "table")
	v.SetDefault("verbose", false)
	v.SetDefault("max_results_per_source", 15)

	v.SetEnvPrefix("HRS")
	v.AutomaticEnv()

	if cfgDir != "" {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath(cfgDir)
	}

	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if !errors.As(err, &notFound) {
			return nil, fmt.Errorf("reading config: %w", err)
		}
	}

	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, err
	}
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = fallbackGitHubToken()
	}
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = 15
	}
	return &cfg, nil
}

func fallbackGitHubToken() string {
	for _, env := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if tok := strings.TrimSpace(os.Getenv(env)); tok != "" {
			return tok
		}
	}
	if ghAuthTokenFn != nil {
		return strings.TrimSpace(ghAuthTokenFn())
	}
	return ""
}

func readGHAuthToken() string {
	path, err := exec.LookPath("gh")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// #nosec G204 -- fixed subcommand using resolved gh binary path.
	out, err := exec.CommandContext(ctx, path, "auth", "token").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
