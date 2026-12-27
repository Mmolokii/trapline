// Package notify sends alerts to services outside this Mac: ntfy, Discord or
// any webhook that takes JSON.
//
// It is a second channel, for when nobody is at the Mac or the alerts there
// were stopped. The audit log is the record: an alert that can't be sent for
// giveUpAfter, or that is still waiting when the daemon stops, is only there.
// Sending never holds up detecting or freezing.
package notify

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
)

const (
	queueSize = 64
	// Retries wait firstRetry, then twice as long each time up to maxRetry.
	firstRetry  = time.Second
	maxRetry    = time.Minute
	giveUpAfter = 10 * time.Minute
	// closeFor is how long Close waits for alerts that are still queued.
	closeFor = 3 * time.Second
)

// Users returns the names a user goes by and their home directory, or
// nothing if it doesn't know the user.
type Users func(uid uint32) (names []string, home string)

// Notifier sends alerts to every sink that is configured.
type Notifier struct {
	channels []*channel
	closing  chan struct{}
	once     sync.Once
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

// report is one incident and what was done about it.
type report struct {
	detection audit.Record
	actions   []audit.Record
}

// channel delivers to one sink, in order. Each has its own, so that one
// that doesn't answer doesn't hold up the others.
type channel struct {
	sink    sink
	client  doer
	build   func(report) Alert
	queue   chan report
	closing <-chan struct{}
	log     *slog.Logger

	mu      sync.Mutex
	problem string // why the last attempt failed
}

// New starts a Notifier. Call Close when done with it.
func New(s config.Sinks, users Users, log *slog.Logger) *Notifier {
	return start(s, users, log, newClient())
}

func start(s config.Sinks, users Users, log *slog.Logger, client doer) *Notifier {
	ctx, cancel := context.WithCancel(context.Background())
	n := &Notifier{closing: make(chan struct{}), cancel: cancel}
	for _, k := range sinks(s) {
		c := &channel{
			sink: k, client: client, queue: make(chan report, queueSize), closing: n.closing,
			build: func(r report) Alert { return newAlert(r, s.RedactPaths, users) },
			log:   log.With("component", "notify", "sink", k.name()),
		}
		n.channels = append(n.channels, c)
		n.wg.Go(func() { c.run(ctx) })
	}
	return n
}

// Send queues an alert about a detection. It never blocks: if a sink is so
// far behind that its queue is full, that sink doesn't get this one. The
// first alerts matter most.
func (n *Notifier) Send(detection audit.Record, actions []audit.Record) {
	for _, c := range n.channels {
		select {
		case c.queue <- report{detection, actions}:
		default:
			c.log.Error("too many alerts are waiting; this one won't be sent", "id", detection.ID)
			c.fail("too many alerts are waiting")
		}
	}
}

// Failing returns why each sink that doesn't work now doesn't, by its name.
func (n *Notifier) Failing() map[string]string {
	out := map[string]string{}
	for _, c := range n.channels {
		c.mu.Lock()
		if c.problem != "" {
			out[c.sink.name()] = c.problem
		}
		c.mu.Unlock()
	}
	return out
}

// Close tries once more to send what is waiting, for at most closeFor.
func (n *Notifier) Close() {
	n.once.Do(func() {
		close(n.closing)
		defer time.AfterFunc(closeFor, n.cancel).Stop()
		n.wg.Wait()
		n.cancel()
	})
}

func (c *channel) fail(why string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.problem = why
}

func (c *channel) run(ctx context.Context) {
	for {
		select {
		case r := <-c.queue:
			c.deliver(ctx, r)
			continue
		case <-c.closing:
		}
		select {
		case r := <-c.queue:
			c.deliver(ctx, r)
		default:
			return
		}
	}
}

// deliver sends one alert, trying again as long as that can help. A panic
// costs that alert, not the daemon.
func (c *channel) deliver(ctx context.Context, r report) {
	defer func() {
		if p := recover(); p != nil {
			c.fail("a bug in Trapline; the daemon's log has the details")
			c.log.Error("recovered from a panic; this alert was not sent", "id", r.detection.ID, "panic", fmt.Sprint(p), "stack", string(debug.Stack()))
		}
	}()
	a := c.build(r)
	begin := time.Now()
	for wait := firstRetry; ; wait = min(2*wait, maxRetry) {
		res := post(ctx, c.client, c.sink, a)
		if res.err == nil {
			c.fail("")
			return
		}
		c.fail(res.err.Error())
		pause := max(wait, res.retryAfter)
		if !res.retry || time.Since(begin)+pause > giveUpAfter || c.isClosing() {
			c.log.Error("couldn't send an alert; the audit log has it", "id", a.ID, "err", res.err)
			return
		}
		if wait == firstRetry {
			c.log.Warn("couldn't send an alert yet; trying again", "id", a.ID, "err", res.err)
		}
		select {
		case <-time.After(pause):
		case <-c.closing: // one last try
		}
	}
}

func (c *channel) isClosing() bool {
	select {
	case <-c.closing:
		return true
	default:
		return false
	}
}
