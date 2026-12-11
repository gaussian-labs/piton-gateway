package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	ModeShadow  = "shadow"
	ModeEnforce = "enforce"
)

// ModelPrice stores per-1M-token prices in microUSD (1 USD = 1_000_000 microUSD).
type ModelPrice struct {
	InputPer1M       int64 `yaml:"input_per_1m"`
	CachedInputPer1M int64 `yaml:"cached_input_per_1m"`
	CacheWrite5m1M   int64 `yaml:"cache_write_5m_per_1m"`
	CacheWrite1h1M   int64 `yaml:"cache_write_1h_per_1m"`
	OutputPer1M      int64 `yaml:"output_per_1m"`
}

type ServerConfig struct {
	Listen               string `yaml:"listen"`
	Mode                 string `yaml:"mode"` // "shadow" or "enforce"
	MaxConcurrentStreams int    `yaml:"max_concurrent_streams"`
	MaxInspectBodyBytes  int64  `yaml:"max_inspect_body_bytes"`
	MaxTrackedRuns       int    `yaml:"max_tracked_runs"`
	RunIdleTTLSeconds    int    `yaml:"run_idle_ttl_seconds"`
}

type UpstreamConfig struct {
	BaseURL             string `yaml:"base_url"`
	APIKeyEnv           string `yaml:"api_key_env"`
	APIKey              string `yaml:"-"` // resolved from env at startup
	InjectStreamOptions *bool  `yaml:"inject_stream_options,omitempty"`
}

type UpstreamsConfig struct {
	OpenAI    UpstreamConfig `yaml:"openai"`
	Anthropic UpstreamConfig `yaml:"anthropic"`
}

type VirtualKeyConfig struct {
	ID                  string  `yaml:"id"`
	KeySHA256           string  `yaml:"key_sha256"`
	Mode                string  `yaml:"mode"` // optional override: "shadow" or "enforce"
	DailyBudgetUSD      float64 `yaml:"daily_budget_usd"`
	DefaultRunBudgetUSD float64 `yaml:"default_run_budget_usd"`
	MaxStepsPerRun      int     `yaml:"max_steps_per_run"`
	LoopWarnAt          int     `yaml:"loop_warn_at"`
	LoopBlockAt         int     `yaml:"loop_block_at"`
	LoopStopAt          int     `yaml:"loop_stop_at"`

	DailyBudgetMicroUSD      int64 `yaml:"-"`
	DefaultRunBudgetMicroUSD int64 `yaml:"-"`
}

type AuditConfig struct {
	JSONLPath  string `yaml:"jsonl_path"`
	WebhookURL string `yaml:"webhook_url"`
}

type Config struct {
	Server      ServerConfig          `yaml:"server"`
	Upstreams   UpstreamsConfig       `yaml:"upstreams"`
	VirtualKeys []VirtualKeyConfig    `yaml:"virtual_keys"`
	Pricing     map[string]ModelPrice `yaml:"pricing"`
	Audit       AuditConfig           `yaml:"audit"`
}

func boolPtr(b bool) *bool { return &b }

// DefaultPricing returns embedded late-2026 per-1M-token prices in microUSD.
// 1 USD = 1_000_000 microUSD. Example: $3.00 / 1M tokens = 3_000_000.
func DefaultPricing() map[string]ModelPrice {
	return map[string]ModelPrice{
		// OpenAI
		"gpt-4o": {
			InputPer1M: 2_500_000, CachedInputPer1M: 1_250_000, OutputPer1M: 10_000_000,
		},
		"gpt-4o-mini": {
			InputPer1M: 150_000, CachedInputPer1M: 75_000, OutputPer1M: 600_000,
		},
		"gpt-4.1": {
			InputPer1M: 2_000_000, CachedInputPer1M: 500_000, OutputPer1M: 8_000_000,
		},
		"gpt-4.1-mini": {
			InputPer1M: 400_000, CachedInputPer1M: 100_000, OutputPer1M: 1_600_000,
		},
		"gpt-5": {
			InputPer1M: 1_250_000, CachedInputPer1M: 125_000, OutputPer1M: 10_000_000,
		},
		"gpt-5-mini": {
			InputPer1M: 250_000, CachedInputPer1M: 25_000, OutputPer1M: 2_000_000,
		},
		"o3": {
			InputPer1M: 2_000_000, CachedInputPer1M: 500_000, OutputPer1M: 8_000_000,
		},
		"o4-mini": {
			InputPer1M: 1_100_000, CachedInputPer1M: 275_000, OutputPer1M: 4_400_000,
		},
		// Anthropic (5m cache write = 1.25x, 1h cache write = 2.0x, cache read = 0.10x)
		"claude-sonnet-4": {
			InputPer1M: 3_000_000, CachedInputPer1M: 300_000, CacheWrite5m1M: 3_750_000, CacheWrite1h1M: 6_000_000, OutputPer1M: 15_000_000,
		},
		"claude-opus-4": {
			InputPer1M: 15_000_000, CachedInputPer1M: 1_500_000, CacheWrite5m1M: 18_750_000, CacheWrite1h1M: 30_000_000, OutputPer1M: 75_000_000,
		},
		"claude-3-5-haiku": {
			InputPer1M: 800_000, CachedInputPer1M: 80_000, CacheWrite5m1M: 1_000_000, CacheWrite1h1M: 1_600_000, OutputPer1M: 4_000_000,
		},
		"claude-haiku-4": {
			InputPer1M: 1_000_000, CachedInputPer1M: 100_000, CacheWrite5m1M: 1_250_000, CacheWrite1h1M: 2_000_000, OutputPer1M: 5_000_000,
		},
		// Conservative default fallback for unknown models ($3/$15 per 1M)
		"default": {
			InputPer1M: 3_000_000, CachedInputPer1M: 300_000, CacheWrite5m1M: 3_750_000, CacheWrite1h1M: 6_000_000, OutputPer1M: 15_000_000,
		},
	}
}

// Load reads, defaults, resolves env secrets, and validates a piton.yaml file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse yaml %q: %w", path, err)
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// LocalDefault builds a zero-config local config using env vars and an ephemeral ptn_local_* key.
func LocalDefault(listen, mode string) (*Config, string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("generate ephemeral key: %w", err)
	}
	plainKey := "ptn_local_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(plainKey))
	keyHash := hex.EncodeToString(sum[:])

	if listen == "" {
		listen = "127.0.0.1:4040"
	}
	if mode == "" {
		mode = ModeEnforce
	}

	cfg := &Config{
		Server: ServerConfig{
			Listen: listen,
			Mode:   mode,
		},
		Upstreams: UpstreamsConfig{
			OpenAI: UpstreamConfig{
				BaseURL:             "https://api.openai.com/v1",
				APIKeyEnv:           "OPENAI_API_KEY",
				InjectStreamOptions: boolPtr(true),
			},
			Anthropic: UpstreamConfig{
				BaseURL:   "https://api.anthropic.com",
				APIKeyEnv: "ANTHROPIC_API_KEY",
			},
		},
		VirtualKeys: []VirtualKeyConfig{
			{
				ID:                  "local-dev",
				KeySHA256:           keyHash,
				DailyBudgetUSD:      25.0,
				DefaultRunBudgetUSD: 2.0,
				MaxStepsPerRun:      40,
				LoopWarnAt:          2,
				LoopBlockAt:         3,
				LoopStopAt:          5,
			},
		},
		Audit: AuditConfig{
			JSONLPath: "./piton-audit.jsonl",
		},
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		return nil, "", err
	}
	return cfg, plainKey, nil
}

func (c *Config) ApplyDefaultsAndValidate() error {
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:4040"
	}
	if c.Server.Mode == "" {
		c.Server.Mode = ModeShadow
	}
	if c.Server.Mode != ModeShadow && c.Server.Mode != ModeEnforce {
		return fmt.Errorf("invalid server.mode %q: must be %q or %q", c.Server.Mode, ModeShadow, ModeEnforce)
	}
	if c.Server.MaxConcurrentStreams <= 0 {
		c.Server.MaxConcurrentStreams = 512
	}
	if c.Server.MaxInspectBodyBytes <= 0 {
		c.Server.MaxInspectBodyBytes = 2 * 1024 * 1024 // 2 MB
	}
	if c.Server.MaxTrackedRuns <= 0 {
		c.Server.MaxTrackedRuns = 10_000
	}
	if c.Server.RunIdleTTLSeconds <= 0 {
		c.Server.RunIdleTTLSeconds = 3600 // 1h
	}

	// Upstreams
	if c.Upstreams.OpenAI.BaseURL == "" {
		c.Upstreams.OpenAI.BaseURL = "https://api.openai.com/v1"
	}
	c.Upstreams.OpenAI.BaseURL = strings.TrimRight(c.Upstreams.OpenAI.BaseURL, "/")
	if c.Upstreams.OpenAI.InjectStreamOptions == nil {
		c.Upstreams.OpenAI.InjectStreamOptions = boolPtr(true)
	}
	if c.Upstreams.OpenAI.APIKeyEnv != "" && c.Upstreams.OpenAI.APIKey == "" {
		c.Upstreams.OpenAI.APIKey = os.Getenv(c.Upstreams.OpenAI.APIKeyEnv)
	}

	if c.Upstreams.Anthropic.BaseURL == "" {
		c.Upstreams.Anthropic.BaseURL = "https://api.anthropic.com"
	}
	c.Upstreams.Anthropic.BaseURL = strings.TrimRight(c.Upstreams.Anthropic.BaseURL, "/")
	if c.Upstreams.Anthropic.APIKeyEnv != "" && c.Upstreams.Anthropic.APIKey == "" {
		c.Upstreams.Anthropic.APIKey = os.Getenv(c.Upstreams.Anthropic.APIKeyEnv)
	}

	// Virtual keys
	if len(c.VirtualKeys) == 0 {
		return fmt.Errorf("virtual_keys must contain at least one key")
	}
	for i := range c.VirtualKeys {
		vk := &c.VirtualKeys[i]
		if vk.ID == "" {
			return fmt.Errorf("virtual_keys[%d].id is required", i)
		}
		vk.KeySHA256 = strings.ToLower(strings.TrimSpace(vk.KeySHA256))
		if len(vk.KeySHA256) != 64 {
			return fmt.Errorf("virtual_keys[%d] (%s): key_sha256 must be 64 hex chars", i, vk.ID)
		}
		if vk.Mode == "" {
			vk.Mode = c.Server.Mode
		}
		if vk.Mode != ModeShadow && vk.Mode != ModeEnforce {
			return fmt.Errorf("virtual_keys[%d] (%s): invalid mode %q", i, vk.ID, vk.Mode)
		}
		if vk.DailyBudgetUSD > 0 {
			vk.DailyBudgetMicroUSD = USDToMicroUSD(vk.DailyBudgetUSD)
		}
		if vk.DefaultRunBudgetUSD > 0 {
			vk.DefaultRunBudgetMicroUSD = USDToMicroUSD(vk.DefaultRunBudgetUSD)
		}
		if vk.MaxStepsPerRun <= 0 {
			vk.MaxStepsPerRun = 40
		}
		if vk.LoopWarnAt <= 0 {
			vk.LoopWarnAt = 2
		}
		if vk.LoopBlockAt <= 0 {
			vk.LoopBlockAt = 3
		}
		if vk.LoopStopAt <= 0 {
			vk.LoopStopAt = 5
		}
	}

	// Merge pricing with defaults
	merged := DefaultPricing()
	for k, v := range c.Pricing {
		merged[strings.ToLower(k)] = v
	}
	c.Pricing = merged

	return nil
}

func USDToMicroUSD(usd float64) int64 {
	return int64(math.Round(usd * 1_000_000))
}

func FormatMicroUSD(micro int64) string {
	return fmt.Sprintf("%.6f", float64(micro)/1_000_000.0)
}

// ResolveModelPrice matches exact model name, then longest prefix, then "default".
func (c *Config) ResolveModelPrice(model string) ModelPrice {
	m := strings.ToLower(strings.TrimSpace(model))
	if p, ok := c.Pricing[m]; ok {
		return p
	}
	bestLen := 0
	var best ModelPrice
	for k, v := range c.Pricing {
		if k == "default" {
			continue
		}
		if strings.HasPrefix(m, k) && len(k) > bestLen {
			bestLen = len(k)
			best = v
		}
	}
	if bestLen > 0 {
		return best
	}
	return c.Pricing["default"]
}
