package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
)

// Secret is a value that must not reach a log or an error message. It prints
// as "[set]", or as nothing if it is empty. Only Reveal returns it.
type Secret string

// Reveal returns the value itself.
func (s Secret) Reveal() string { return string(s) }

func (s Secret) String() string {
	if s == "" {
		return ""
	}
	return "[set]"
}

// GoString covers %#v.
func (s Secret) GoString() string { return fmt.Sprintf("%q", s.String()) }

// LogValue covers slog.
func (s Secret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalJSON covers JSON.
func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// MarshalYAML covers YAML.
func (s Secret) MarshalYAML() (any, error) { return s.String(), nil }

// Sinks are the services outside this Mac that alerts are sent to as well.
// One without a url is off. A url can be all it takes to read the alerts or
// to switch them off, so it is as secret as a token.
type Sinks struct {
	// RedactPaths replaces home directories with ~ and removes user names.
	RedactPaths bool    `yaml:"redact_paths"`
	Ntfy        Ntfy    `yaml:"ntfy"`
	Discord     Discord `yaml:"discord"`
	Webhook     Webhook `yaml:"webhook"`
}

// Ntfy is a topic on ntfy.sh or another ntfy server.
type Ntfy struct {
	URL   Secret `yaml:"url"`
	Token Secret `yaml:"token"`
}

// Discord is a channel's webhook.
type Discord struct {
	URL Secret `yaml:"url"`
}

// Webhook is any service that accepts JSON.
type Webhook struct {
	URL   Secret `yaml:"url"`
	Token Secret `yaml:"token"`
}

// Enabled reports whether any sink is set.
func (s Sinks) Enabled() bool { return s.Ntfy.URL != "" || s.Discord.URL != "" || s.Webhook.URL != "" }

var (
	ntfyTopic      = regexp.MustCompile(`/[-_A-Za-z0-9]{1,64}$`)
	discordWebhook = regexp.MustCompile(`^/api/(v[0-9]+/)?webhooks/[0-9]+/[-_A-Za-z0-9]+$`)
)

func (s Sinks) validate() error {
	for _, k := range []struct {
		key        string
		url, token Secret
		check      func(*url.URL) string
	}{
		{"sinks.ntfy", s.Ntfy.URL, s.Ntfy.Token, func(u *url.URL) string {
			if u.RawQuery != "" || !ntfyTopic.MatchString(u.Path) {
				return "must end in a topic, like https://ntfy.sh/<topic>"
			}
			return ""
		}},
		{"sinks.discord", s.Discord.URL, "", func(u *url.URL) string {
			h := strings.ToLower(u.Hostname())
			ours := h == "discord.com" || strings.HasSuffix(h, ".discord.com") || h == "discordapp.com"
			if !ours || u.RawQuery != "" || !discordWebhook.MatchString(u.Path) {
				return "must be a webhook that Discord gave you, like https://discord.com/api/webhooks/<number>/<token>"
			}
			return ""
		}},
		{"sinks.webhook", s.Webhook.URL, s.Webhook.Token, func(*url.URL) string { return "" }},
	} {
		if k.url == "" {
			if k.token != "" {
				return &ValidationError{k.key + ".token", k.token, "set without a url"}
			}
			continue
		}
		// The error of url.Parse quotes the url.
		u, err := url.Parse(k.url.Reveal())
		why := ""
		switch {
		case err != nil:
			why = "not a valid url"
		case u.Scheme != "https":
			why = "must start with https://, so that nobody on the way can read the alerts"
		case u.Hostname() == "":
			why = "names no server"
		case u.User != nil:
			why = "must not hold a user name or password; use a token"
		case u.Fragment != "":
			why = "must not hold a #"
		default:
			why = k.check(u)
		}
		if why != "" {
			return &ValidationError{k.key + ".url", k.url, why}
		}
		if strings.ContainsFunc(k.token.Reveal(), func(r rune) bool { return r <= ' ' || r > '~' }) {
			return &ValidationError{k.key + ".token", k.token, "must be plain characters without spaces"}
		}
	}
	return nil
}
