package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Mmolokii/trapline/internal/config"
)

const requestTimeout = 10 * time.Second

// sink is how one service wants its alerts.
type sink interface {
	name() string
	request(a Alert) (target, token config.Secret, h http.Header, body []byte, err error)
}

func sinks(s config.Sinks) []sink {
	var out []sink
	if s.Ntfy.URL != "" {
		out = append(out, ntfy(s.Ntfy))
	}
	if s.Discord.URL != "" {
		out = append(out, discord(s.Discord))
	}
	if s.Webhook.URL != "" {
		out = append(out, webhook(s.Webhook))
	}
	return out
}

// ntfy: https://docs.ntfy.sh/publish/
type ntfy config.Ntfy

// ntfyLimit is a little under the 4,096 bytes above which ntfy turns a
// message into an attachment.
const ntfyLimit = 4000

func (ntfy) name() string { return "ntfy" }

func (s ntfy) request(a Alert) (target, token config.Secret, h http.Header, body []byte, err error) {
	h = http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Title": {a.title()}, "Priority": {"4"}}
	if a.Action == "freeze" {
		h.Set("Priority", "5")
	}
	return s.URL, s.Token, h, []byte(cutBytes(a.text(plain), ntfyLimit)), nil
}

// discord: https://docs.discord.com/developers/resources/webhook
type discord config.Discord

// discordLimit is a little under the 2,000 characters Discord accepts. It is
// in bytes, so never too long.
const discordLimit = 1950

func (discord) name() string { return "discord" }

func (s discord) request(a Alert) (target, token config.Secret, h http.Header, body []byte, err error) {
	msg := map[string]any{
		"content": cutBytes("**"+a.title()+"**\n"+a.text(code), discordLimit),
		// Whatever a file is called, it can't ping anyone.
		"allowed_mentions": map[string]any{"parse": []string{}},
	}
	body, err = json.Marshal(msg)
	return s.URL, "", http.Header{"Content-Type": {"application/json"}}, body, err
}

type webhook config.Webhook

func (webhook) name() string { return "webhook" }

func (s webhook) request(a Alert) (target, token config.Secret, h http.Header, body []byte, err error) {
	body, err = json.Marshal(a)
	return s.URL, s.Token, http.Header{"Content-Type": {"application/json"}}, body, err
}

type doer interface {
	Do(r *http.Request) (*http.Response, error)
}

// newClient trusts the certificates macOS trusts. It uses no proxy from the
// environment, and follows no redirect: that would send the alert, and where
// decoys are, to a server nobody configured.
func newClient() *http.Client {
	return &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: requestTimeout,
			ForceAttemptHTTP2:   true,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// result is how one attempt went. Its error holds no secret.
type result struct {
	err        error
	retry      bool
	retryAfter time.Duration
}

func post(ctx context.Context, client doer, s sink, a Alert) result {
	target, token, h, body, err := s.request(a)
	if err != nil {
		return result{err: errors.New("couldn't encode the alert")}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.Reveal(), bytes.NewReader(body))
	if err != nil { // it quotes the url
		return result{err: errors.New("the url isn't valid")}
	}
	req.Header = h
	req.Header.Set("User-Agent", "trapline")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token.Reveal())
	}
	resp, err := client.Do(req)
	if err != nil {
		var u *url.Error // its text is the url and the cause
		if errors.As(err, &u) {
			err = u.Err
		}
		return result{err: err, retry: true}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.CopyN(io.Discard, resp.Body, 64<<10) // so that the connection can be used again
	code := resp.StatusCode
	if code >= 200 && code < 300 {
		return result{}
	}
	return result{
		err:        fmt.Errorf("the server answered %d %s", code, http.StatusText(code)),
		retry:      code >= 500 || code == http.StatusTooManyRequests || code == http.StatusRequestTimeout,
		retryAfter: retryAfter(resp.Header.Get("Retry-After")),
	}
}

// retryAfter reads the header's form in seconds. The other one is a date,
// which these services don't send.
func retryAfter(h string) time.Duration {
	s, err := strconv.ParseFloat(h, 64)
	if err != nil || !(s > 0) {
		return 0
	}
	return time.Duration(min(s, giveUpAfter.Seconds()) * float64(time.Second))
}
