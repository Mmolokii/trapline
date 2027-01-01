// Package config loads and validates Trapline's configuration file
// (ADR 0006): YAML, strictly decoded, every key defaulted and validated.
//
// The root daemon trusts this file to decide whether to freeze processes and
// which baits to plant, so Load also refuses a file (or its directory) that
// anyone but root could change. Otherwise an unprivileged stealer could switch
// Trapline off by editing it. Every key is documented in
// docs/configuration.md; a test keeps the two in step.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"

	"go.yaml.in/yaml/v3"
)

// DefaultPath is where the daemon reads its configuration.
const DefaultPath = "/Library/Application Support/Trapline/config.yaml"

// MaxSize is the largest configuration file accepted. Real files are a few
// hundred bytes; the limit stops a huge file from exhausting the daemon's
// memory.
const MaxSize = 64 << 10

var (
	// ErrTooLarge is returned for input over MaxSize.
	ErrTooLarge = errors.New("config file is larger than 64 KiB")
	// ErrInsecure is returned when the file or its directory could be changed
	// by someone other than its required owner, or isn't a regular file.
	ErrInsecure = errors.New("config file is not safe to trust")
)

// Mode is how the policy engine responds to a detection.
type Mode string

const (
	// ModeLearning alerts on everything and freezes only unsigned, ad-hoc
	// signed or un-notarized code (BUILD_PROMPT §0.7).
	ModeLearning Mode = "learning"
	// ModeEnforcing freezes per category severity.
	ModeEnforcing Mode = "enforcing"
)

// FreezeScope says which processes a freeze covers (BUILD_PROMPT §0.8).
type FreezeScope string

const (
	// FreezeProcess freezes only the process that touched the bait.
	FreezeProcess FreezeScope = "process"
	// FreezeUntrustedAncestors also freezes its ancestors that are neither
	// platform binaries nor allowlisted, stopping at the first platform binary.
	FreezeUntrustedAncestors FreezeScope = "untrusted-ancestors"
)

// Category names a family of baits.
type Category string

// The categories. The bait catalog (#14) must define exactly these.
const (
	CategoryWallet    Category = "wallet"    // Exodus, Electrum
	CategoryBrowser   Category = "browser"   // a Chromium-family profile for a browser that isn't installed
	CategoryFirefox   Category = "firefox"   // a Firefox profile, if Firefox isn't installed
	CategoryMessenger Category = "messenger" // Discord and Telegram sessions, for apps that aren't installed
	CategoryAWS       Category = "aws"       // a credentials backup next to ~/.aws/credentials
	CategoryGCP       Category = "gcp"       // a Google Cloud service account key
	CategoryAzure     Category = "azure"     // a copy of the Azure CLI's folder
	CategorySSH       Category = "ssh"       // a private key with a non-default name
	CategoryEnv       Category = "env"       // .env files in plausible project folders
	CategoryDocuments Category = "documents" // password lists and the like in ~/Downloads
)

// Categories lists every known category in catalog order.
func Categories() []Category {
	return []Category{CategoryWallet, CategoryBrowser, CategoryFirefox, CategoryMessenger, CategoryAWS, CategoryGCP, CategoryAzure, CategorySSH, CategoryEnv, CategoryDocuments}
}

// Config is the whole configuration file.
type Config struct {
	// Version of the file format. Only 1 exists.
	Version int `yaml:"version"`
	// Mode is learning or enforcing.
	Mode Mode `yaml:"mode"`
	// LearningDays is how long learning mode lasts after install before
	// Trapline suggests switching to enforcing (1–90).
	LearningDays int `yaml:"learning_days"`
	// FreezeScope is process or untrusted-ancestors.
	FreezeScope FreezeScope `yaml:"freeze_scope"`
	// Baits configures what is planted.
	Baits Baits `yaml:"baits"`
	// Sinks also sends alerts to services outside this Mac.
	Sinks Sinks `yaml:"sinks"`
}

// Baits configures the bait engine.
type Baits struct {
	// Categories to plant. Each is still skipped where the safety rules
	// forbid it (ADR 0007).
	Categories []Category `yaml:"categories"`
}

// Default returns the configuration used when no file exists, and the base
// every file is decoded over.
func Default() Config {
	return Config{
		Version:      1,
		Mode:         ModeLearning,
		LearningDays: 7,
		FreezeScope:  FreezeUntrustedAncestors,
		Baits:        Baits{Categories: Categories()},
		Sinks:        Sinks{RedactPaths: true},
	}
}

// ValidationError reports a key whose value isn't allowed.
type ValidationError struct {
	Key    string // the YAML key, dotted for nested keys
	Value  any
	Reason string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("config: %s: %v: %s", e.Key, e.Value, e.Reason)
}

// Validate checks every key.
func (c Config) Validate() error {
	if c.Version != 1 {
		return &ValidationError{"version", c.Version, "only version 1 exists"}
	}
	switch c.Mode {
	case ModeLearning, ModeEnforcing:
	default:
		return &ValidationError{"mode", fmt.Sprintf("%q", c.Mode), `must be "learning" or "enforcing"`}
	}
	if c.LearningDays < 1 || c.LearningDays > 90 {
		return &ValidationError{"learning_days", c.LearningDays, "must be between 1 and 90"}
	}
	switch c.FreezeScope {
	case FreezeProcess, FreezeUntrustedAncestors:
	default:
		return &ValidationError{"freeze_scope", fmt.Sprintf("%q", c.FreezeScope), `must be "process" or "untrusted-ancestors"`}
	}
	if len(c.Baits.Categories) == 0 {
		return &ValidationError{"baits.categories", "[]", "list at least one category; Trapline detects nothing without baits"}
	}
	known := Categories()
	seen := make(map[Category]bool, len(known))
	for _, cat := range c.Baits.Categories {
		if !slices.Contains(known, cat) {
			return &ValidationError{"baits.categories", cat, fmt.Sprintf("unknown category; known: %v", known)}
		}
		if seen[cat] {
			return &ValidationError{"baits.categories", cat, "listed twice"}
		}
		seen[cat] = true
	}
	return c.Sinks.validate()
}

// Parse decodes a configuration file over the defaults and validates it.
// Unknown keys, duplicate keys and more than one YAML document are errors.
func Parse(b []byte) (Config, error) {
	if len(b) > MaxSize {
		return Config{}, ErrTooLarge
	}
	c := Default()
	// Decoding over the defaults keeps every key the file leaves out. An
	// explicit `categories:` (null) or `[]` empties the list, and Validate
	// rejects it rather than silently falling back to the defaults.
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true) // duplicate keys are always an error in yaml.v3
	switch err := dec.Decode(&c); {
	case errors.Is(err, io.EOF):
		// Empty, or only comments: the defaults.
	case err != nil:
		return Config{}, fmt.Errorf("config: %w", err)
	default:
		var extra any
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			return Config{}, errors.New("config: the file holds more than one YAML document; remove the extra `---`")
		}
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Source says where a loaded configuration came from.
type Source string

const (
	// SourceFile means the configuration was read from the file.
	SourceFile Source = "file"
	// SourceDefaults means no file exists and the defaults are in use.
	SourceDefaults Source = "defaults"
)

// Load reads the configuration at path, which must be a regular file owned by
// root, not writable by group or others, in a directory with the same
// properties. If it configures a sink, only the owner may be able to read it.
// A missing file gives the defaults.
func Load(path string) (Config, Source, error) {
	return load(path, 0)
}

func load(path string, ownerUID int) (Config, Source, error) {
	f, err := openTrusted(path, ownerUID)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), SourceDefaults, nil
	}
	if err != nil {
		return Config{}, "", fmt.Errorf("%s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return Config{}, "", fmt.Errorf("%s: %w", path, err)
	}
	c, err := Parse(b)
	if err != nil {
		return Config{}, "", fmt.Errorf("%s: %w", path, err)
	}
	if c.Sinks.Enabled() {
		// Whoever can read a Discord webhook's url can delete the webhook.
		fi, err := f.Stat()
		if err != nil {
			return Config{}, "", fmt.Errorf("%s: %w", path, err)
		}
		if p := fi.Mode().Perm(); p&0o077 != 0 {
			return Config{}, "", fmt.Errorf("%s: %w: it holds the secrets of an alert sink, and mode %04o lets others read them. Run: sudo chmod 600 '%s'", path, ErrInsecure, p, path)
		}
	}
	return c, SourceFile, nil
}
