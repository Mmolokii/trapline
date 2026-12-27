package notify

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// homeOf finds whose home directory a path is in.
var homeOf = regexp.MustCompile(`(?i)^(?:/System/Volumes/Data)?(/Users/([^/]+))`)

// newRedactor returns a function that replaces home directories with ~ and
// the names of their owners with [user] (BUILD_PROMPT §0.13). It knows those
// whose home is in one of the report's paths, and those whose processes are
// in the report.
func newRedactor(r report, users Users) func(string) string {
	var homes, names []string
	uids := map[uint32]bool{}
	look := func(path string, uid uint32) {
		if m := homeOf.FindStringSubmatch(path); m != nil && !strings.EqualFold(m[2], "Shared") {
			homes, names = append(homes, m[1]), append(names, m[2])
		}
		uids[uid] = true
	}
	d := r.detection
	look(d.Bait, d.Process.UID)
	look(d.Process.Executable, d.Process.UID)
	if t := d.Detection; t != nil {
		look(t.DestPath, d.Process.UID)
		look(t.Origin, d.Process.UID)
		for _, a := range t.Ancestry {
			look(a.Executable, a.UID)
		}
		if t.Responsible != nil {
			look(t.Responsible.Executable, t.Responsible.UID)
		}
		if t.Target != nil {
			look(t.Target.Executable, t.Target.UID)
		}
	}
	for _, a := range r.actions {
		look(a.Process.Executable, a.Process.UID)
	}
	for uid := range uids {
		if uid < 500 || users == nil { // the system's own accounts
			continue
		}
		called, home := users(uid)
		if len(home) > 1 {
			homes = append(homes, home)
		}
		for _, n := range called {
			names = append(append(names, n), strings.Fields(n)...)
		}
	}
	names = slices.DeleteFunc(names, func(n string) bool { return len([]rune(n)) < 2 })

	inHome := anyOf(homes, `()(?:/System/Volumes/Data)?`, `(/|$|[^\pL\pN._-])`)
	named := anyOf(names, `(^|[^\pL\pN])`, `($|[^\pL\pN])`)
	return func(s string) string {
		if inHome != nil {
			s = inHome.ReplaceAllString(s, "${1}~${2}")
		}
		if named != nil {
			// Twice: two names in a row share the character between them.
			for range 2 {
				s = named.ReplaceAllString(s, "${1}[user]${2}")
			}
		}
		return s
	}
}

// anyOf matches any of words, the longest first, in any case.
func anyOf(words []string, before, after string) *regexp.Regexp {
	if len(words) == 0 {
		return nil
	}
	slices.SortFunc(words, func(a, b string) int { return len(b) - len(a) })
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = regexp.QuoteMeta(strings.ToValidUTF8(w, "\uFFFD"))
	}
	return regexp.MustCompile(`(?i)` + before + `(?:` + strings.Join(quoted, "|") + `)` + after)
}

// escape makes s safe to show: an attacker chooses their own file names, and
// some characters hide or reorder what is around them.
func escape(s string) string {
	var b strings.Builder
	for _, c := range s {
		if unicode.IsPrint(c) {
			b.WriteRune(c)
		} else {
			q := strconv.QuoteRuneToASCII(c)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}
