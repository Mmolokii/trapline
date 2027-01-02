package eslogger

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Mmolokii/trapline/internal/event"
)

const fixtureRoot = "../../../testdata/eslogger"

// Recorded by scripts/record-fixtures.sh; the files live under
// /private/tmp/trapline-fixture/files once scrubbed.
const dir = "/private/tmp/trapline-fixture/files"

// Operations a fixture set may lack. Empty: the recorder produces all 11 on
// macOS 15 and 26. exchangedata and copyfile are reported by ES even though
// APFS rejects both calls.
var notRecorded = map[event.Op]bool{}

type fixture struct {
	version string
	lines   [][]byte
}

func loadFixtures(t testing.TB) []fixture {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(fixtureRoot, "*", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no fixtures under %s", fixtureRoot)
	}
	var out []fixture
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		fx := fixture{version: filepath.Base(filepath.Dir(p))}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<22)
		for sc.Scan() {
			fx.lines = append(fx.lines, append([]byte(nil), sc.Bytes()...))
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		out = append(out, fx)
	}
	return out
}

// TestFixturesDecode: every recorded line decodes into a valid event, and
// every subscribed operation except those not yet recorded appears.
func TestFixturesDecode(t *testing.T) {
	for _, fx := range loadFixtures(t) {
		t.Run(fx.version, func(t *testing.T) {
			seen := map[event.Op]int{}
			var lastSeq uint64
			for i, line := range fx.lines {
				e, err := Decode(line)
				if err != nil {
					t.Fatalf("line %d: %v", i+1, err)
				}
				if err := e.Validate(); err != nil {
					t.Fatalf("line %d: decoded event invalid: %v", i+1, err)
				}
				if e.Seq <= lastSeq {
					t.Errorf("line %d: global_seq_num %d not increasing (previous %d)", i+1, e.Seq, lastSeq)
				}
				lastSeq = e.Seq
				seen[e.Op]++
			}
			for _, op := range event.Ops() {
				if seen[op] == 0 && !notRecorded[op] {
					t.Errorf("fixture has no %v event", op)
				}
			}
		})
	}
}

// TestFixtureSemantics checks that specific recorded operations decode to the
// right paths and fields, so the decoder isn't merely error-free.
func TestFixtureSemantics(t *testing.T) {
	for _, fx := range loadFixtures(t) {
		t.Run(fx.version, func(t *testing.T) {
			var events []event.Event
			for _, line := range fx.lines {
				e, err := Decode(line)
				if err != nil {
					t.Fatal(err)
				}
				events = append(events, e)
			}
			find := func(desc string, match func(event.Event) bool) event.Event {
				t.Helper()
				for _, e := range events {
					if match(e) {
						return e
					}
				}
				t.Fatalf("no event: %s", desc)
				return event.Event{}
			}
			wallet := dir + "/wallet.dat"

			w := find("open wallet for write", func(e event.Event) bool {
				return e.Op == event.OpOpen && e.File.Path == wallet && e.Access.Writes()
			})
			if w.File.Inode == 0 || w.File.Dev == 0 || w.Process.PID == 0 || w.Process.PIDVersion == 0 {
				t.Errorf("open lacks identity: %+v", w)
			}
			find("open wallet for read by cat", func(e event.Event) bool {
				return e.Op == event.OpOpen && e.File.Path == wallet && e.Access == event.AccessRead &&
					e.Process.SigningID == "com.apple.cat" && e.Process.PlatformBinary &&
					e.Process.Executable == "/bin/cat" && e.Process.TeamID == ""
			})
			find("close wallet modified", func(e event.Event) bool {
				return e.Op == event.OpClose && e.File.Path == wallet && e.Modified
			})
			find("link", func(e event.Event) bool {
				return e.Op == event.OpLink && e.File.Path == wallet && e.DestPath == dir+"/wallet-link.dat"
			})
			find("rename to a new path", func(e event.Event) bool {
				return e.Op == event.OpRename && e.File.Path == dir+"/wallet-link.dat" && e.DestPath == dir+"/wallet-renamed.dat"
			})
			find("clone", func(e event.Event) bool {
				return e.Op == event.OpClone && e.File.Path == wallet && e.DestPath == dir+"/wallet-clone.dat"
			})
			find("copyfile syscall to a new name", func(e event.Event) bool {
				return e.Op == event.OpCopyFile && e.File.Path == wallet && e.DestPath == dir+"/wallet-sys-copy.dat"
			})
			find("exchangedata", func(e event.Event) bool {
				return e.Op == event.OpExchangeData && e.File.Path == dir+"/swap-a.dat" && e.DestPath == dir+"/swap-b.dat"
			})
			find("truncate", func(e event.Event) bool {
				return e.Op == event.OpTruncate && e.File.Path == dir+"/wallet-clone.dat"
			})
			find("unlink", func(e event.Event) bool {
				return e.Op == event.OpUnlink && e.File.Path == dir+"/wallet-renamed.dat"
			})
			sleeper := dir + "/sleeper"
			stop := find("SIGSTOP to sleeper", func(e event.Event) bool {
				return e.Op == event.OpSignal && e.Signal == 17 && e.Target.Executable == sleeper
			})
			// The sleeper's signing ID depends on how it was built (a copy of
			// /bin/sleep on the CI images, compiled ad hoc elsewhere), so only
			// its presence is checked.
			if stop.Target.SigningID == "" || stop.Target.PID == 0 {
				t.Errorf("signal target = %+v", stop.Target)
			}
			find("SIGCONT to sleeper", func(e event.Event) bool {
				return e.Op == event.OpSignal && e.Signal == 19 && e.Target.Executable == sleeper
			})
			find("pid_suspend", func(e event.Event) bool {
				return e.Op == event.OpSuspendResume && e.Suspend == event.SuspendSuspend && e.Target.Executable == sleeper
			})
			find("pid_resume", func(e event.Event) bool {
				return e.Op == event.OpSuspendResume && e.Suspend == event.SuspendResume && e.Target.Executable == sleeper
			})
		})
	}
}

// TestFixturesAreScrubbed enforces AGENTS.md never-do #6: no recording user
// name, home directory or host name in committed fixtures. In CI this checks
// the runner's names; locally, yours.
func TestFixturesAreScrubbed(t *testing.T) {
	homePath := regexp.MustCompile(`\\?/Users\\?/([^\\/"]+)`)
	var names []string
	if u, err := user.Current(); err == nil && u.Username != "user" && len(u.Username) >= 3 {
		names = append(names, u.Username)
	}
	if h, err := os.Hostname(); err == nil {
		if short, _, _ := strings.Cut(h, "."); len(short) >= 3 && short != "host" {
			names = append(names, short)
		}
	}
	for _, fx := range loadFixtures(t) {
		for i, line := range fx.lines {
			for _, m := range homePath.FindAllSubmatch(line, -1) {
				if string(m[1]) != "user" {
					t.Errorf("%s line %d: unscrubbed home path %q", fx.version, i+1, m[0])
				}
			}
			for _, n := range names {
				if regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(n) + `\b`).Match(line) {
					t.Errorf("%s line %d: contains %q", fx.version, i+1, n)
				}
			}
		}
		meta, err := os.ReadFile(filepath.Join(fixtureRoot, fx.version, "metadata.json"))
		if err != nil {
			t.Errorf("%s: metadata: %v", fx.version, err)
			continue
		}
		var md map[string]string
		if err := json.Unmarshal(meta, &md); err != nil || md["macos"] != fx.version {
			t.Errorf("%s: metadata %s (err %v)", fx.version, meta, err)
		}
	}
}

// firstLine returns a decoded-as-map copy of the first fixture line with the
// given event, to build synthetic variants from real data.
func firstLine(t *testing.T, op string) map[string]any {
	t.Helper()
	for _, fx := range loadFixtures(t) {
		for _, line := range fx.lines {
			var m map[string]any
			if err := json.Unmarshal(line, &m); err != nil {
				t.Fatal(err)
			}
			if ev, ok := m["event"].(map[string]any); ok && ev[op] != nil {
				return m
			}
		}
	}
	t.Fatalf("no %s line in fixtures", op)
	return nil
}

func encode(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// at walks a dotted path through nested maps and returns the parent map and
// final key.
func at(m map[string]any, path string) (map[string]any, string) {
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		m = m[k].(map[string]any)
	}
	return m, keys[len(keys)-1]
}

func TestMissingRequiredFields(t *testing.T) {
	tests := []struct{ op, field string }{
		{"open", "time"},
		{"open", "global_seq_num"},
		{"open", "process"},
		{"open", "process.audit_token"},
		{"open", "process.audit_token.pid"},
		{"open", "process.signing_id"},
		{"open", "process.codesigning_flags"},
		{"open", "process.executable"},
		{"open", "process.executable.path"},
		{"open", "event.open.fflag"},
		{"open", "event.open.file"},
		{"open", "event.open.file.path"},
		{"close", "event.close.target"},
		{"unlink", "event.unlink.target"},
		{"truncate", "event.truncate.target.path"},
		{"rename", "event.rename.source"},
		{"rename", "event.rename.destination_type"},
		{"rename", "event.rename.destination.new_path"},
		{"rename", "event.rename.destination.new_path.filename"},
		{"rename", "event.rename.destination.new_path.dir"},
		{"link", "event.link.target_filename"},
		{"link", "event.link.target_dir"},
		{"clone", "event.clone.target_name"},
		{"exchangedata", "event.exchangedata.file2"},
		{"signal", "event.signal.sig"},
		{"signal", "event.signal.target"},
		{"signal", "event.signal.target.audit_token"},
		{"signal", "event.signal.target.codesigning_flags"},
		{"proc_suspend_resume", "event.proc_suspend_resume.type"},
		{"proc_suspend_resume", "event.proc_suspend_resume.target"},
	}
	for _, tt := range tests {
		t.Run(tt.op+"/"+tt.field, func(t *testing.T) {
			m := firstLine(t, tt.op)
			parent, key := at(m, tt.field)
			delete(parent, key)
			_, err := Decode(encode(t, m))
			if !errors.Is(err, ErrMissingField) {
				t.Fatalf("Decode without %s: err = %v, want ErrMissingField", tt.field, err)
			}
			var fe *FieldError
			if !errors.As(err, &fe) || !strings.HasPrefix(fe.Field, strings.TrimSuffix(tt.field, ".path")) {
				t.Errorf("FieldError = %+v, want field %s", fe, tt.field)
			}
		})
	}
}

func TestNullSigningIDIsMissing(t *testing.T) {
	m := firstLine(t, "open")
	m["process"].(map[string]any)["signing_id"] = nil
	if _, err := Decode(encode(t, m)); !errors.Is(err, ErrMissingField) {
		t.Fatalf("null signing_id: err = %v", err)
	}
}

func TestCodeSigningFlags(t *testing.T) {
	for _, tt := range []struct {
		flags           uint32
		valid, hardened bool
	}{
		{0x26010801, true, true},  // recorded on a platform binary
		{0x26010800, false, true}, // the same with CS_VALID cleared
		{0x1, true, false},
		{0x20002001, true, false}, // ad-hoc, as the Go linker signs
		{0x0, false, false},       // unsigned
		{0xfffeffff, true, false},
	} {
		m := firstLine(t, "open")
		m["process"].(map[string]any)["codesigning_flags"] = tt.flags
		e, err := Decode(encode(t, m))
		if err != nil {
			t.Fatal(err)
		}
		if e.Process.SignatureValid != tt.valid || e.Process.Hardened != tt.hardened {
			t.Errorf("flags %#x: %+v", tt.flags, e.Process)
		}
	}
}

func TestNullCodesigningFlagsIsMissing(t *testing.T) {
	m := firstLine(t, "open")
	m["process"].(map[string]any)["codesigning_flags"] = nil
	if _, err := Decode(encode(t, m)); !errors.Is(err, ErrMissingField) {
		t.Fatalf("null codesigning_flags: err = %v", err)
	}
}

func TestOptionalFields(t *testing.T) {
	m := firstLine(t, "open")
	p := m["process"].(map[string]any)
	delete(p, "responsible_audit_token")
	delete(p, "team_id")
	p["tty"] = map[string]any{"path": "/dev/ttys003"}
	delete(m["event"].(map[string]any)["open"].(map[string]any)["file"].(map[string]any), "stat")
	e, err := Decode(encode(t, m))
	if err != nil {
		t.Fatal(err)
	}
	if e.Process.ResponsiblePID != 0 || e.Process.TeamID != "" || e.Process.TTY != "/dev/ttys003" || e.File.Inode != 0 {
		t.Errorf("optional fields: %+v", e)
	}

	p["team_id"] = "ABCDE12345"
	p["signing_id"] = ""
	e, err = Decode(encode(t, m))
	if err != nil || e.Process.TeamID != "ABCDE12345" || e.Process.SigningID != "" {
		t.Errorf("team id / empty signing id: %+v, %v", e.Process, err)
	}
}

func TestMalformed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(m map[string]any)
		raw    string
		want   error
	}{
		{name: "not json", raw: `{"time":`, want: ErrMalformed},
		{name: "json array", raw: `[1,2]`, want: ErrMalformed},
		{name: "no event", raw: `{"time":"2026-11-29T00:00:00Z"}`, want: ErrMissingField},
		{name: "two events", raw: `{"event":{"open":{},"close":{}}}`, want: ErrMalformed},
		{name: "unknown event", raw: `{"event":{"mmap":{}}}`, want: ErrUnknownEvent},
		{name: "bad time", mutate: func(m map[string]any) { m["time"] = "yesterday" }, want: ErrMalformed},
		{name: "relative path", mutate: func(m map[string]any) {
			m["event"].(map[string]any)["open"].(map[string]any)["file"].(map[string]any)["path"] = "rel/x"
		}, want: ErrMalformed},
		{name: "empty path", mutate: func(m map[string]any) {
			m["event"].(map[string]any)["open"].(map[string]any)["file"].(map[string]any)["path"] = ""
		}, want: ErrMissingField},
		{name: "event body wrong type", mutate: func(m map[string]any) { m["event"] = map[string]any{"open": "x"} }, want: ErrMalformed},
		{name: "fflag wrong type", mutate: func(m map[string]any) {
			m["event"].(map[string]any)["open"].(map[string]any)["fflag"] = "rw"
		}, want: ErrMalformed},
		{name: "pid zero", mutate: func(m map[string]any) {
			m["process"].(map[string]any)["audit_token"].(map[string]any)["pid"] = 0
		}, want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			line := []byte(tt.raw)
			if tt.mutate != nil {
				m := firstLine(t, "open")
				tt.mutate(m)
				line = encode(t, m)
			}
			if _, err := Decode(line); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestRenameToExistingFile(t *testing.T) {
	m := firstLine(t, "rename")
	r := m["event"].(map[string]any)["rename"].(map[string]any)
	r["destination_type"] = 0
	r["destination"] = map[string]any{"existing_file": map[string]any{"path": dir + "/old.dat", "stat": map[string]any{"st_dev": -3, "st_ino": 42}}}
	e, err := Decode(encode(t, m))
	if err != nil || e.DestPath != dir+"/old.dat" {
		t.Fatalf("rename over existing: dest %q, err %v", e.DestPath, err)
	}
	if e.DestInode != 42 || e.DestDev != 0xfffffffd {
		t.Errorf("the file that was there: %d on %#x", e.DestInode, e.DestDev)
	}
	r["destination_type"] = 7
	if _, err := Decode(encode(t, m)); !errors.Is(err, ErrMalformed) {
		t.Errorf("destination_type 7: err = %v", err)
	}
}

func TestDestNameWithSlashIsMalformed(t *testing.T) {
	m := firstLine(t, "link")
	m["event"].(map[string]any)["link"].(map[string]any)["target_filename"] = "../../etc/passwd"
	if _, err := Decode(encode(t, m)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("slash in name: err = %v", err)
	}
}

// The recorded copyfile only covers a new target name (target_file null).
// These variants, built from a recorded clone event with the
// es_event_copyfile_t field names, cover copying over an existing file.
func TestCopyfileSynthetic(t *testing.T) {
	base := func() map[string]any {
		m := firstLine(t, "clone")
		c := m["event"].(map[string]any)["clone"].(map[string]any)
		delete(m["event"].(map[string]any), "clone")
		m["event"].(map[string]any)["copyfile"] = map[string]any{"source": c["source"], "mode": 0o644, "flags": 0}
		return m
	}
	m := base()
	cf := m["event"].(map[string]any)["copyfile"].(map[string]any)
	cf["target_file"] = map[string]any{"path": dir + "/existing.dat"}
	e, err := Decode(encode(t, m))
	if err != nil || e.Op != event.OpCopyFile || e.DestPath != dir+"/existing.dat" {
		t.Fatalf("copyfile over existing: %+v, %v", e, err)
	}

	m = base()
	cf = m["event"].(map[string]any)["copyfile"].(map[string]any)
	cf["target_file"] = nil
	cf["target_dir"] = map[string]any{"path": dir}
	cf["target_name"] = "new.dat"
	e, err = Decode(encode(t, m))
	if err != nil || e.DestPath != dir+"/new.dat" {
		t.Fatalf("copyfile to new name: %+v, %v", e, err)
	}

	delete(cf, "target_name")
	if _, err := Decode(encode(t, m)); !errors.Is(err, ErrMissingField) {
		t.Errorf("copyfile without target: err = %v", err)
	}
}

func TestSuspendTypes(t *testing.T) {
	m := firstLine(t, "proc_suspend_resume")
	s := m["event"].(map[string]any)["proc_suspend_resume"].(map[string]any)
	// es_proc_suspend_resume_type_t in ESTypes.h: 0 suspend, 1 resume,
	// 3 shutdown sockets (there is no 2). Values outside the enum decode as
	// SuspendUnknown and are still delivered, so a future macOS can't blind
	// tamper detection (#70).
	for typ, want := range map[int]event.SuspendKind{
		0: event.SuspendSuspend, 1: event.SuspendResume, 3: event.SuspendShutdownSockets,
		2: event.SuspendUnknown, 4: event.SuspendUnknown, -1: event.SuspendUnknown,
	} {
		s["type"] = typ
		e, err := Decode(encode(t, m))
		if err != nil || e.Suspend != want || e.Target == nil {
			t.Errorf("type %d: kind %v, err %v", typ, e.Suspend, err)
		}
	}
}

func TestFieldErrorMessage(t *testing.T) {
	e := &FieldError{Op: "open", Field: "event.open.file.path", Err: ErrMissingField}
	if got := e.Error(); got != "eslogger open: event.open.file.path: missing required field" {
		t.Errorf("Error() = %q", got)
	}
	e.Op = ""
	if got := e.Error(); !strings.HasPrefix(got, "eslogger: event.open") {
		t.Errorf("Error() without op = %q", got)
	}
}

// FuzzDecode: no input crashes the decoder; anything it accepts is a valid
// event; every error wraps one of the three sentinels.
func FuzzDecode(f *testing.F) {
	for _, fx := range loadFixtures(f) {
		for _, line := range fx.lines {
			f.Add(line)
		}
	}
	f.Add([]byte(`{"event":{"open":null}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		e, err := Decode(line)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrMissingField) && !errors.Is(err, ErrUnknownEvent) {
				t.Fatalf("error wraps no sentinel: %v", err)
			}
			if e.Op != event.OpInvalid {
				t.Fatalf("non-zero event returned with error: %+v", e)
			}
			return
		}
		if verr := e.Validate(); verr != nil {
			t.Fatalf("accepted invalid event %+v: %v", e, verr)
		}
		if bytes.Contains(line, []byte("\x00")) && strings.Contains(e.File.Path, "\x00") {
			t.Logf("NUL in path accepted: %q", e.File.Path)
		}
	})
}

// st_dev is a signed 32-bit dev_t; the decoder keeps its bit pattern so it
// matches uint64(uint32(stat.Dev)) from syscall.Stat_t on darwin.
func TestDevIDKeepsBitPattern(t *testing.T) {
	for in, want := range map[int64]uint64{
		16777230:   16777230,
		-633917693: 3661049603, // seen on a GitHub runner (macOS 26)
		-1:         0xFFFFFFFF,
		0:          0,
	} {
		if got := devID(in); got != want {
			t.Errorf("devID(%d) = %d, want %d", in, got, want)
		}
		if int32(in) == int32(-633917693) && uint64(uint32(int32(in))) != want {
			t.Errorf("devID disagrees with the Stat_t conversion for %d", in)
		}
	}
}
