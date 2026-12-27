package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const discordURL = "https://discord.com/api/webhooks/123/EXAMPLE-token_1"

func TestSinks(t *testing.T) {
	c, err := Parse([]byte("sinks:\n  redact_paths: false\n  ntfy: {url: https://ntfy.sh/my-topic_1, token: tk_EXAMPLE}\n  discord:\n    url: " + discordURL + "\n  webhook: {url: 'https://hooks.example.com:8443/in?key=EXAMPLE'}\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := c.Sinks
	if s.RedactPaths || s.Ntfy.URL.Reveal() != "https://ntfy.sh/my-topic_1" || s.Ntfy.Token.Reveal() != "tk_EXAMPLE" ||
		s.Discord.URL.Reveal() != discordURL || s.Webhook.URL.Reveal() != "https://hooks.example.com:8443/in?key=EXAMPLE" || !s.Enabled() {
		t.Error("a value was lost")
	}
	c, err = Parse([]byte("sinks:\n  ntfy: {url: https://ntfy.sh/t}\n"))
	if err != nil || !c.Sinks.RedactPaths {
		t.Errorf("paths must be redacted unless switched off: %v, %v", c.Sinks.RedactPaths, err)
	}
	if Default().Sinks.Enabled() {
		t.Error("a sink is on by default")
	}
}

func TestBadSinks(t *testing.T) {
	for _, tc := range []struct{ yaml, key string }{
		{"ntfy: {url: http://ntfy.sh/hunter2}", "sinks.ntfy.url"},
		{"ntfy: {url: ntfy.sh/hunter2}", "sinks.ntfy.url"},
		{"ntfy: {url: 'https://ntfy.sh/'}", "sinks.ntfy.url"},
		{"ntfy: {url: 'https://ntfy.sh/hunter2?x=1'}", "sinks.ntfy.url"},
		{"ntfy: {url: 'https:///hunter2'}", "sinks.ntfy.url"},
		{"ntfy: {token: hunter2}", "sinks.ntfy.token"},
		{`ntfy: {url: https://ntfy.sh/t, token: "hunter2\r\nX: y"}`, "sinks.ntfy.token"},
		{"discord: {url: https://discord.com.example.com/api/webhooks/1/hunter2}", "sinks.discord.url"},
		{"discord: {url: https://notdiscord.com/api/webhooks/1/hunter2}", "sinks.discord.url"},
		{"discord: {url: https://discord.com/channels/1/hunter2}", "sinks.discord.url"},
		{"webhook: {url: http://localhost/hunter2}", "sinks.webhook.url"},
		{"webhook: {url: 'https://me:hunter2@example.com/'}", "sinks.webhook.url"},
		{"webhook: {url: 'https://example.com/#hunter2'}", "sinks.webhook.url"},
		{`webhook: {url: "https://example.com/hunter2\x7f"}`, "sinks.webhook.url"},
		{"webhook: {token: hunter2}", "sinks.webhook.token"},
	} {
		_, err := Parse([]byte("sinks:\n  " + tc.yaml + "\n"))
		var v *ValidationError
		if !errors.As(err, &v) || v.Key != tc.key {
			t.Errorf("%s: %v, want an error about %s", tc.yaml, err, tc.key)
		} else if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error shows the secret: %v", err)
		}
	}
}

func TestSecretsDontPrint(t *testing.T) {
	c := Default()
	c.Sinks.Ntfy = Ntfy{URL: "hunter2", Token: "hunter2"}
	c.Sinks.Discord.URL, c.Sinks.Webhook = "hunter2", Webhook{URL: "hunter2", Token: "hunter2"}
	var out bytes.Buffer
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		fmt.Fprintf(&out, f+"\n", c)
		fmt.Fprintf(&out, f+"\n", c.Sinks.Ntfy.URL)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "config", c, "url", c.Sinks.Ntfy.URL)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "config", c, "url", c.Sinks.Ntfy.URL)
	j, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	y, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	out.Write(j)
	out.Write(y)
	if strings.Contains(out.String(), "hunter2") || !strings.Contains(out.String(), "[set]") {
		t.Error(out.String())
	}
	if Secret("").String() != "" {
		t.Error("an unset secret looks set")
	}
}
