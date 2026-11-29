//go:build unix

package measure

import (
	"runtime"
	"testing"
	"time"
)

func TestParseCPUTime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"0:01.23":     1230 * time.Millisecond,
		"2:03.50":     2*time.Minute + 3500*time.Millisecond,
		"1:02:03.00":  time.Hour + 2*time.Minute + 3*time.Second,
		"1-00:00:01":  24*time.Hour + time.Second,
		"  0:00.01\n": 10 * time.Millisecond,
	} {
		got, err := parseCPUTime(in)
		if err != nil || got != want {
			t.Errorf("parseCPUTime(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "12", "a:b", "1:2:3:4", "x-0:01", "0:xx"} {
		if _, err := parseCPUTime(bad); err == nil {
			t.Errorf("parseCPUTime(%q): want error", bad)
		}
	}
}

func TestLiveClockSelf(t *testing.T) {
	var c LiveClock
	a, err := c.Self()
	if err != nil {
		t.Fatal(err)
	}
	for i, x := 0, 0; i < 5_000_000; i++ {
		x += i
		_ = x
	}
	b, err := c.Self()
	if err != nil || b < a {
		t.Errorf("Self went %v → %v (%v)", a, b, err)
	}
	if _, err := c.Eslogger(); err == nil {
		t.Error("Eslogger() without an eslogger child: want error")
	}
}

func TestDescribeMachine(t *testing.T) {
	m := DescribeMachine()
	if runtime.GOOS == "darwin" && (m.MacOS == "unknown" || m.Cores == "unknown" || m.MemoryGB == "unknown") {
		t.Errorf("DescribeMachine on macOS = %+v", m)
	}
}
