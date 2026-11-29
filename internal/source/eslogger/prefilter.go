package eslogger

import (
	"bytes"
	"path"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// Prefilter decides, from the raw bytes of an eslogger line, whether the line
// can possibly concern a bait, so only those lines pay for JSON decoding
// (BUILD_PROMPT §0.6, §0.14). Its Keep method is what Config.Keep expects.
//
// It matches file names, not paths: the bait files' base names plus the base
// names of tracked derivatives (the destination of a link, rename, clone,
// copy or exchange whose source is a bait). Matching a name rather than a
// path means a hard link or copy elsewhere is still caught; the matcher
// downstream decides exactly. A false keep costs one decode; a false drop is
// a missed detection, so Keep errs towards keeping.
//
// How (docs/performance.md has the measurements behind this): one pass over
// the line visits every JSON string value whose key can carry a file name
// (path, filename, target_filename, target_name), takes the text after its
// last '/', and looks that up in a hash set. The cost depends on the line's
// length, not on the number of names watched. A first version that ran
// bytes.Contains once per name cost more than decoding every line at 50
// names. The pass relies on a JSON property: inside a string every '"' is
// escaped, so the bytes `":"` only ever occur where a key meets a string
// value.
//
// Names are compared in the form they take inside eslogger's JSON: eslogger
// escapes '"', '\', '/' and control characters (testdata/eslogger/README.md).
//
// signal and proc_suspend_resume events are always kept, recognised by their
// es_event_type_t numbers: they're rare, and the responder needs them to
// notice someone unfreezing a frozen process (M4). A line whose event type
// can't be read is kept too.
//
// Keep is safe to call concurrently with Set and Add: the name set is
// replaced atomically, never modified in place.
type Prefilter struct {
	fold bool // compare ASCII case-insensitively
	set  atomic.Pointer[needleSet]
	mu   sync.Mutex // serialises Set and Add
}

type needleSet struct {
	names map[string]struct{} // base names as given, for Add's de-duplication
	keys  map[string]struct{} // JSON-escaped (and folded, if fold) names
}

// es_event_type_t values (EndpointSecurity's ABI; seen in every fixture).
const (
	esEventSignal        = 31
	esEventSuspendResume = 93
)

var (
	eventTypeKey = []byte(`"event_type":`)
	stringValue  = []byte(`":"`) // end of a key, then the start of a string value
)

// Keys whose string values can hold a bait's name: "path" in every file
// object, and the bare names in rename (filename), link (target_filename)
// and clone/copyfile (target_name).
var nameKeys = [][]byte{[]byte("path"), []byte("filename"), []byte("target_filename"), []byte("target_name")}

// foldScratch bounds the stack buffer used to fold a name before lookup.
// Longer names (beyond any real file name's 255 bytes, escaped) are kept
// without lookup: erring towards a decode.
const foldScratch = 1024

// NewPrefilter returns a prefilter matching the base names of the given
// paths. With fold, ASCII letters match case-insensitively.
func NewPrefilter(fold bool, paths ...string) *Prefilter {
	f := &Prefilter{fold: fold}
	f.Set(paths)
	return f
}

// Set replaces every needle with the base names of paths (e.g. after the
// bait manifest changes).
func (f *Prefilter) Set(paths []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set.Store(f.build(nil, paths))
}

// Add adds the base names of paths to the current needles (e.g. a tracked
// derivative). Names already present are ignored.
func (f *Prefilter) Add(paths ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.set.Store(f.build(f.set.Load(), paths))
}

// Len returns the number of distinct names being matched.
func (f *Prefilter) Len() int {
	return len(f.set.Load().keys)
}

func (f *Prefilter) build(old *needleSet, paths []string) *needleSet {
	n := &needleSet{names: map[string]struct{}{}, keys: map[string]struct{}{}}
	if old != nil {
		for name := range old.names {
			n.names[name] = struct{}{}
		}
		for k := range old.keys {
			n.keys[k] = struct{}{}
		}
	}
	for _, p := range paths {
		name := path.Base(p)
		if name == "" || name == "." || name == "/" {
			continue
		}
		if _, dup := n.names[name]; dup {
			continue
		}
		n.names[name] = struct{}{}
		key := jsonEscape(name)
		if f.fold {
			key = foldASCII(key, key)
		}
		n.keys[string(key)] = struct{}{}
	}
	return n
}

// Keep reports whether line may concern a bait (or is a process operation)
// and must be decoded.
func (f *Prefilter) Keep(line []byte) bool {
	switch t, ok := eventType(line); {
	case !ok, t == esEventSignal, t == esEventSuspendResume:
		return true
	}
	set := f.set.Load()
	if len(set.keys) == 0 {
		return false
	}
	var scratch [foldScratch]byte
	for rest := line; ; {
		i := bytes.Index(rest, stringValue)
		if i < 0 {
			return false
		}
		key := rest[:i]
		if q := bytes.LastIndexByte(key, '"'); q >= 0 {
			key = key[q+1:]
		}
		value, after := stringBody(rest[i+len(stringValue):])
		rest = after
		if !isNameKey(key) {
			continue
		}
		name := value[bytes.LastIndexByte(value, '/')+1:] // after "\/" or "/"
		if len(name) == 0 {
			continue
		}
		if f.fold {
			if len(name) > len(scratch) {
				return true
			}
			name = foldASCII(scratch[:0], name)
		}
		if _, ok := set.keys[string(name)]; ok {
			return true
		}
	}
}

func isNameKey(key []byte) bool {
	for _, k := range nameKeys {
		if bytes.Equal(key, k) {
			return true
		}
	}
	return false
}

// eventType reads the "event_type" number from a line.
func eventType(line []byte) (int, bool) {
	i := bytes.Index(line, eventTypeKey)
	if i < 0 {
		return 0, false
	}
	n, digits := 0, 0
	for _, c := range line[i+len(eventTypeKey):] {
		if c < '0' || c > '9' || digits > 6 {
			break
		}
		n = n*10 + int(c-'0')
		digits++
	}
	return n, digits > 0
}

// stringBody splits s, which starts just after a JSON string's opening quote,
// into the string's raw (still escaped) body and the bytes after its closing
// quote. An unterminated string returns all of s and nothing after.
func stringBody(s []byte) (body, after []byte) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // skip the escaped byte
		case '"':
			return s[:i], s[i+1:]
		}
	}
	return s, nil
}

// foldASCII writes src to dst[:0] with ASCII letters lower-cased, growing dst
// if needed, and returns it. Non-ASCII bytes are copied unchanged. dst may
// alias src.
func foldASCII(dst, src []byte) []byte {
	if cap(dst) < len(src) {
		dst = make([]byte, len(src))
	} else {
		dst = dst[:len(src)]
	}
	for i, c := range src {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		dst[i] = c
	}
	return dst
}

// jsonEscape returns s as it appears inside a JSON string written by
// eslogger: '"' '\' and '/' are backslash-escaped, control characters use
// \b \f \n \r \t or \u00XX, everything else (including UTF-8) is copied.
func jsonEscape(s string) []byte {
	const hex = "0123456789abcdef"
	out := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '"' || c == '\\' || c == '/':
			out = append(out, '\\', c)
		case c == '\b':
			out = append(out, '\\', 'b')
		case c == '\f':
			out = append(out, '\\', 'f')
		case c == '\n':
			out = append(out, '\\', 'n')
		case c == '\r':
			out = append(out, '\\', 'r')
		case c == '\t':
			out = append(out, '\\', 't')
		case c < 0x20:
			out = append(out, '\\', 'u', '0', '0', hex[c>>4], hex[c&0xf])
		case c < utf8.RuneSelf:
			out = append(out, c)
		default:
			_, size := utf8.DecodeRuneInString(s[i:])
			out = append(out, s[i:i+size]...)
			i += size
			continue
		}
		i++
	}
	return out
}
