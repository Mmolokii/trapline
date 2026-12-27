package notify

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/detect"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

func users(uid uint32) (names []string, home string) {
	if uid != 501 {
		return nil, ""
	}
	return []string{"jdoe", "Jane Doe"}, "/Users/jdoe"
}

func sample() (audit.Record, []audit.Record) {
	thief := event.Process{PID: 4242, PIDVersion: 3, Executable: "/Users/jdoe/Downloads/Free VPN.app/x", SigningID: "a.out", SignatureValid: true, CDHash: "ab", UID: 501}
	inc := detect.Incident{
		ID: "0123456789abcdef", Time: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC), Category: "wallet", Decoy: "exodus",
		Bait: "/Users/jdoe/Library/w/seed.seco", Kind: "read", Op: "open", Process: thief,
		Ancestry: []detect.Ancestor{{PID: 1, Executable: "/sbin/launchd"}}, Responsible: &detect.Ancestor{PID: 4000, Name: "Free VPN"},
	}
	return audit.NewDetection(inc, policy.Decision{Action: policy.ActionFreeze, Mode: config.ModeEnforcing, Reason: "because"}),
		[]audit.Record{audit.NewAction(inc, respond.Outcome{Action: "freeze", Process: thief, Status: respond.StatusDone, At: inc.Time})}
}

type buffer struct {
	mu sync.Mutex
	bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Buffer.Write(p)
}

func (b *buffer) text() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.String()
}

func logTo(b *buffer) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

type got struct {
	path, body string
	h          http.Header
}

// server is a sink on TLS, and client trusts it.
func server(t *testing.T, answer http.HandlerFunc) (srv *httptest.Server, client *http.Client, reqs chan got) {
	t.Helper()
	reqs = make(chan got, 10)
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		reqs <- got{r.Method + " " + r.URL.RequestURI(), string(b), r.Header}
		answer(w, r)
	}))
	srv.Config.ErrorLog = nil
	t.Cleanup(srv.Close)
	client = newClient()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
	return srv, client, reqs
}

func ok(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }

func TestEverySink(t *testing.T) {
	srv, client, reqs := server(t, ok)
	sinks := config.Sinks{
		RedactPaths: true,
		Ntfy:        config.Ntfy{URL: config.Secret(srv.URL + "/topic"), Token: "tk_EXAMPLE"},
		Discord:     config.Discord{URL: config.Secret(srv.URL + "/api/webhooks/1/x")},
		Webhook:     config.Webhook{URL: config.Secret(srv.URL + "/in?key=EXAMPLE"), Token: "EXAMPLE"},
	}
	var log buffer
	n := start(sinks, users, logTo(&log), client)
	n.Send(sample())
	n.Close()
	n.Close() // harmless
	n.Send(sample())
	close(reqs)
	byPath := map[string]got{}
	for r := range reqs {
		byPath[r.path] = r
		if strings.Contains(strings.ToLower(r.body), "doe") {
			t.Errorf("%s names the user: %s", r.path, r.body)
		}
	}
	nt := byPath["POST /topic"]
	want := `x opened the decoy ~/Library/w/seed.seco
Program: ~/Downloads/Free VPN.app/x (PID 4242), ad-hoc signed, so by nobody known
Started by: /sbin/launchd
On behalf of: Free VPN
Frozen: x (PID 4242)
Time: ` + time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC).Local().Format("2006-01-02 15:04:05 MST") + `
Incident: 0123456789abcdef
`
	if nt.body != want || nt.h.Get("Title") != "Trapline: a decoy was touched" || nt.h.Get("Priority") != "5" || nt.h.Get("Authorization") != "Bearer tk_EXAMPLE" {
		t.Errorf("ntfy: %+v", nt)
	}
	var d struct {
		Content  string `json:"content"`
		Mentions struct {
			Parse []string `json:"parse"`
		} `json:"allowed_mentions"`
	}
	dc := byPath["POST /api/webhooks/1/x"]
	if err := json.Unmarshal([]byte(dc.body), &d); err != nil || d.Mentions.Parse == nil || len(d.Mentions.Parse) != 0 ||
		!strings.HasPrefix(d.Content, "**Trapline: a decoy was touched**\n`x` opened the decoy `~/Library") || dc.h.Get("Authorization") != "" {
		t.Errorf("discord: %v %+v", err, dc)
	}
	var a Alert
	wh := byPath["POST /in?key=EXAMPLE"]
	if err := json.Unmarshal([]byte(wh.body), &a); err != nil || a.V != 1 || a.Path != "~/Library/w/seed.seco" || a.Action != "freeze" ||
		len(a.Results) != 1 || a.Results[0].Status != "done" || a.Process.PID != 4242 || a.Parents[0].PID != 1 || wh.h.Get("Authorization") != "Bearer EXAMPLE" {
		t.Errorf("webhook: %v %+v", err, wh)
	}
	if log.text() != "" || len(n.Failing()) != 0 {
		t.Errorf("log %q, failing %v", log.text(), n.Failing())
	}
}

func TestPathsAsTheyAre(t *testing.T) {
	d, acts := sample()
	if a := newAlert(report{d, acts}, false, users); a.Path != d.Bait || a.Process.Executable != d.Process.Executable {
		t.Errorf("%+v", a)
	}
}

// TestNoRedirects: a redirect would hand the alert to a server nobody chose.
func TestNoRedirects(t *testing.T) {
	other, _, otherReqs := server(t, ok)
	srv, client, _ := server(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/hunter2", http.StatusTemporaryRedirect)
	})
	var log buffer
	n := start(config.Sinks{Webhook: config.Webhook{URL: config.Secret(srv.URL + "/hunter2")}}, nil, logTo(&log), client)
	n.Send(sample())
	n.Close()
	if len(otherReqs) != 0 || !strings.Contains(n.Failing()["webhook"], "307") || strings.Contains(log.text(), "hunter2") {
		t.Errorf("%d requests, failing %v, log %s", len(otherReqs), n.Failing(), log.text())
	}
}

// TestOnlyTrustedServers: with a certificate nobody vouches for nothing is
// sent, and the reason holds no secret.
func TestOnlyTrustedServers(t *testing.T) {
	srv, _, reqs := server(t, ok)
	srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	d, acts := sample()
	s := ntfy{URL: config.Secret(srv.URL + "/hunter2"), Token: "hunter2"}
	res := post(t.Context(), newClient(), s, newAlert(report{d, acts}, true, nil))
	if res.err == nil || !strings.Contains(res.err.Error(), "certificate") || strings.Contains(res.err.Error(), "hunter2") || len(reqs) != 0 {
		t.Errorf("%v, %d requests", res.err, len(reqs))
	}
	s.URL = "https://example.com/hunter2\x7f"
	if res := post(t.Context(), newClient(), s, Alert{}); res.err == nil || res.retry || strings.Contains(res.err.Error(), "hunter2") {
		t.Errorf("%+v", res)
	}
}

// fake answers from a script; the last entry repeats.
type fake struct {
	mu     sync.Mutex
	script []func() (*http.Response, error)
	at     []time.Time
	bodies []string
}

func (f *fake) Do(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.at, f.bodies = append(f.at, time.Now()), append(f.bodies, string(b))
	step := f.script[min(len(f.at), len(f.script))-1]
	f.mu.Unlock()
	if step == nil { // never answers
		<-r.Context().Done()
		return nil, &url.Error{Op: "Post", URL: r.URL.String(), Err: r.Context().Err()}
	}
	return step()
}

func (f *fake) calls() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time{}, f.at...)
}

func status(code int, after string) func() (*http.Response, error) {
	return func() (*http.Response, error) {
		return &http.Response{StatusCode: code, Header: http.Header{"Retry-After": {after}}, Body: http.NoBody}, nil
	}
}

func offline() (*http.Response, error) {
	return nil, &url.Error{Op: "Post", URL: "https://example.com/hunter2", Err: errors.New("no such host")}
}

var hook = config.Sinks{Webhook: config.Webhook{URL: "https://example.com/hunter2", Token: "hunter2"}}

func TestRetries(t *testing.T) {
	for name, tc := range map[string]struct {
		script []func() (*http.Response, error)
		waits  []time.Duration
		failed string
	}{
		"back online":   {[]func() (*http.Response, error){offline, offline, status(500, ""), status(200, "")}, []time.Duration{1, 2, 4}, ""},
		"rate limited":  {[]func() (*http.Response, error){status(429, "64.5"), status(204, "")}, []time.Duration{64}, ""},
		"refused":       {[]func() (*http.Response, error){status(403, "")}, nil, "403"},
		"wait too long": {[]func() (*http.Response, error){status(429, "86400")}, []time.Duration{600}, "429"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := &fake{script: tc.script}
				var log buffer
				n := start(hook, nil, logTo(&log), f)
				n.Send(sample())
				time.Sleep(time.Hour)
				at := f.calls()
				if name == "wait too long" {
					if len(at) != 2 { // once at once, once after ten minutes
						t.Errorf("%d attempts", len(at))
					}
				} else if len(at) != len(tc.waits)+1 {
					t.Fatalf("%d attempts, want %d", len(at), len(tc.waits)+1)
				}
				for i, w := range tc.waits {
					if d := at[i+1].Sub(at[i]); d.Truncate(time.Second) != w*time.Second {
						t.Errorf("wait %d is %v, want %ds", i, d, w)
					}
				}
				if got := n.Failing()["webhook"]; tc.failed == "" && got != "" || !strings.Contains(got, tc.failed) {
					t.Errorf("failing: %q", got)
				}
				if strings.Contains(log.text(), "hunter2") {
					t.Error(log.text())
				}
				n.Close()
			})
		})
	}
}

func TestGivesUpAndGoesOn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{script: []func() (*http.Response, error){offline}}
		var log buffer
		n := start(hook, nil, logTo(&log), f)
		n.Send(sample())
		time.Sleep(time.Hour)
		at := f.calls()
		if took := at[len(at)-1].Sub(at[0]); took > giveUpAfter || took < giveUpAfter-2*maxRetry {
			t.Errorf("tried for %v", took)
		}
		if !strings.Contains(log.text(), "couldn't send an alert; the audit log has it") || n.Failing()["webhook"] != "no such host" || strings.Contains(log.text(), "hunter2") {
			t.Errorf("failing %v, log %s", n.Failing(), log.text())
		}
		f.mu.Lock()
		f.script = []func() (*http.Response, error){status(200, "")}
		f.mu.Unlock()
		n.Send(sample())
		synctest.Wait()
		if len(n.Failing()) != 0 {
			t.Errorf("still failing: %v", n.Failing())
		}
		n.Close()
	})
}

// TestASinkThatHangs doesn't hold up the caller, the other sinks or a
// shutdown.
func TestASinkThatHangs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{script: []func() (*http.Response, error){nil}}
		var log buffer
		n := start(hook, nil, logTo(&log), f)
		begin := time.Now()
		for range queueSize + 1 {
			n.Send(sample())
			synctest.Wait()
		}
		if len(n.Failing()) != 0 {
			t.Error("failing before the queue is full")
		}
		n.Send(sample())
		if time.Since(begin) != 0 || !strings.Contains(n.Failing()["webhook"], "too many") || !strings.Contains(log.text(), "won't be sent") {
			t.Errorf("after %v: %v", time.Since(begin), n.Failing())
		}
		n.Close()
		if d := time.Since(begin); d != closeFor {
			t.Errorf("closing took %v", d)
		}
	})
}

// TestCloseSendsWhatIsWaiting, also one that is between two attempts.
func TestCloseSendsWhatIsWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{script: []func() (*http.Response, error){offline, offline, offline, status(200, "")}}
		n := start(hook, nil, slog.New(slog.DiscardHandler), f)
		n.Send(sample())
		n.Send(sample())
		time.Sleep(3500 * time.Millisecond) // three attempts; the next is at 7 s
		begin := time.Now()
		n.Close()
		if len(f.calls()) != 5 || len(n.Failing()) != 0 || time.Since(begin) != 0 {
			t.Errorf("%d attempts, failing %v, after %v", len(f.calls()), n.Failing(), time.Since(begin))
		}
	})
}

// TestABugCostsOneAlert, not the daemon it runs in.
func TestABugCostsOneAlert(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := &fake{script: []func() (*http.Response, error){func() (*http.Response, error) { panic("bug") }, status(200, "")}}
		var log buffer
		n := start(hook, nil, logTo(&log), f)
		n.Send(sample())
		synctest.Wait()
		if n.Failing()["webhook"] == "" || !strings.Contains(log.text(), "recovered from a panic") {
			t.Errorf("failing %v, log %s", n.Failing(), log.text())
		}
		n.Send(sample())
		n.Close()
		if len(f.calls()) != 2 || len(n.Failing()) != 0 {
			t.Errorf("%d calls, failing %v", len(f.calls()), n.Failing())
		}
	})
}

func TestNoSinks(t *testing.T) {
	n := New(config.Default().Sinks, nil, slog.New(slog.DiscardHandler))
	n.Send(sample())
	if len(n.Failing()) != 0 {
		t.Error("nothing to fail")
	}
	n.Close()
}
