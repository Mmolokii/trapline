package eslogger_test

// Prefilter benchmarks (#8). Recorded system-wide traffic is too large to
// commit, so it's read from TRAPLINE_TRAFFIC (a .jsonl or .jsonl.gz from
// scripts/record-traffic.sh, or the "Record eslogger fixtures" workflow's
// traffic artifact). Without it the committed fixtures are used, which are
// far smaller and only about the fixture folder; the benchmark logs which.
//
//	TRAPLINE_TRAFFIC=/path/to/traffic.jsonl.gz go test -run '^$' -bench . ./internal/source/eslogger/

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Mmolokii/trapline/internal/source/eslogger"
	"github.com/Mmolokii/trapline/internal/source/replay"
)

var (
	trafficOnce  sync.Once
	trafficLines [][]byte
	trafficRaw   []byte
	trafficFrom  string
	trafficErr   error
)

func traffic(b *testing.B) ([][]byte, []byte) {
	b.Helper()
	trafficOnce.Do(func() {
		var paths []string
		if p := os.Getenv("TRAPLINE_TRAFFIC"); p != "" {
			paths = []string{p}
			trafficFrom = p
		} else {
			paths, trafficErr = filepath.Glob("../../../testdata/eslogger/*/events.jsonl")
			trafficFrom = "committed fixtures (set TRAPLINE_TRAFFIC for system-wide traffic)"
		}
		var all bytes.Buffer
		for _, p := range paths {
			f, err := os.Open(p)
			if err != nil {
				trafficErr = err
				return
			}
			var r io.Reader = f
			if filepath.Ext(p) == ".gz" {
				gz, err := gzip.NewReader(f)
				if err != nil {
					trafficErr = err
					return
				}
				r = gz
			}
			if _, err := io.Copy(&all, r); err != nil {
				trafficErr = err
			}
			_ = f.Close()
		}
		trafficRaw = all.Bytes()
		sc := bufio.NewScanner(bytes.NewReader(trafficRaw))
		sc.Buffer(make([]byte, 1<<20), 1<<23)
		for sc.Scan() {
			if len(sc.Bytes()) > 0 {
				trafficLines = append(trafficLines, append([]byte(nil), sc.Bytes()...))
			}
		}
	})
	if trafficErr != nil {
		b.Fatal(trafficErr)
	}
	if len(trafficLines) == 0 {
		b.Fatal("no traffic lines")
	}
	return trafficLines, trafficRaw
}

// baitNames returns n plausible bait file names: real decoy names first, then
// generated ones. None is expected to appear in ordinary traffic.
func baitNames(n int) []string {
	real := []string{
		"/Users/user/Library/Application Support/Exodus/exodus.wallet/seed.seco",
		"/Users/user/.electrum/wallets/default_wallet",
		"/Users/user/Library/Application Support/Vivaldi/Default/Login Data",
		"/Users/user/Library/Application Support/Vivaldi/Default/Web Data",
		"/Users/user/.aws/credentials.bak",
		"/Users/user/.ssh/id_ed25519_github_old",
		"/Users/user/Documents/projects/billing-api/.env.production",
		"/Users/user/Documents/Passwords.kdbx",
		"/Users/user/Documents/2fa-backup-codes.txt",
		"/Users/user/Library/Application Support/Telegram Desktop/tdata/key_datas",
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		if i < len(real) {
			out = append(out, real[i])
		} else {
			out = append(out, fmt.Sprintf("/Users/user/Library/Application Support/Decoy%03d/vault-%03d.dat", i, i))
		}
	}
	return out
}

func BenchmarkPrefilterKeep(b *testing.B) {
	lines, _ := traffic(b)
	b.Logf("traffic: %d lines from %s", len(lines), trafficFrom)
	var total int
	for _, l := range lines {
		total += len(l)
	}
	for _, fold := range []bool{false, true} {
		for _, n := range []int{10, 50, 200} {
			name := fmt.Sprintf("fold=%v/needles=%d", fold, n)
			b.Run(name, func(b *testing.B) {
				f := eslogger.NewPrefilter(fold, baitNames(n)...)
				kept := 0
				b.SetBytes(int64(total / len(lines)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if f.Keep(lines[i%len(lines)]) {
						kept++
					}
				}
				b.ReportMetric(100*float64(kept)/float64(b.N), "%kept")
			})
		}
	}
}

// BenchmarkDecodeEveryLine is the cost the prefilter avoids: decoding every
// line as if there were no prefilter.
func BenchmarkDecodeEveryLine(b *testing.B) {
	lines, _ := traffic(b)
	var total int
	for _, l := range lines {
		total += len(l)
	}
	b.SetBytes(int64(total / len(lines)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = eslogger.Decode(lines[i%len(lines)])
	}
}

// BenchmarkReplayPipeline runs the whole recording through the replay source
// (read, prefilter, decode, deliver), with and without the prefilter. One op
// is the whole recording; ns/line is reported for comparison.
func BenchmarkReplayPipeline(b *testing.B) {
	lines, raw := traffic(b)
	cases := []struct {
		name string
		keep func([]byte) bool
	}{
		{"no-prefilter", nil},
		{"prefilter-exact-50", eslogger.NewPrefilter(false, baitNames(50)...).Keep},
		{"prefilter-fold-50", eslogger.NewPrefilter(true, baitNames(50)...).Keep},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(raw)))
			start := time.Now()
			delivered := 0
			for i := 0; i < b.N; i++ {
				s := replay.New(context.Background(), bytes.NewReader(raw), replay.Options{Keep: c.keep, Buffer: 1024})
				for range s.Events() {
					delivered++
				}
				if err := s.Close(); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(time.Since(start).Nanoseconds())/float64(b.N*len(lines)), "ns/line")
			b.ReportMetric(float64(delivered)/float64(b.N), "events/op")
		})
	}
}
