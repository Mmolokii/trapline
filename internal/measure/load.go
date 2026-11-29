package measure

import (
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// DefaultLoadFiles are files every Mac has, opened round-robin by Load.
var DefaultLoadFiles = []string{
	"/usr/share/dict/words",
	"/etc/hosts",
	"/etc/services",
	"/etc/protocols",
	"/usr/share/misc/ascii",
}

// Load opens (and reads 4 KiB of) files round-robin at about rate opens per
// second until ctx ends, and returns how many opens it made. It produces a
// steady, reproducible stream of file events for "under load" measurements;
// `trapline debug measure --load-rate` runs it in a separate process so its
// CPU isn't counted as Trapline's.
func Load(ctx context.Context, rate int, files []string) (int, error) {
	if rate <= 0 {
		return 0, errors.New("load rate must be positive")
	}
	var usable []string
	for _, f := range files {
		if _, err := os.Stat(f); err == nil {
			usable = append(usable, f)
		}
	}
	if len(usable) == 0 {
		return 0, errors.New("none of the load files exist")
	}
	const tick = 10 * time.Millisecond
	perTick := float64(rate) * tick.Seconds()
	t := time.NewTicker(tick)
	defer t.Stop()
	buf := make([]byte, 4096)
	var owed float64
	opens, next := 0, 0
	for {
		select {
		case <-ctx.Done():
			return opens, nil
		case <-t.C:
		}
		owed += perTick
		for ; owed >= 1; owed-- {
			f, err := os.Open(usable[next%len(usable)])
			next++
			if err != nil {
				continue
			}
			_, _ = io.ReadFull(f, buf)
			_ = f.Close()
			opens++
		}
	}
}
