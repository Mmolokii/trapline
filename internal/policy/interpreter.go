package policy

import (
	"errors"
	"regexp"
	"strings"
)

// ErrInterpreter means a rule would allow a shell or an interpreter.
// Infostealers commonly run through them, so allowing one allows any script
// (ADR 0005). The ADR leaves room for a rule with a parent-process
// condition; an event doesn't carry its parent's signing identity, so no
// such rule exists yet and interpreters are refused outright.
var ErrInterpreter = errors.New("shells and interpreters can't be allowed: the rule would allow every script they run")

// interpreters are programs whose job is to run code given to them, by the
// last part of their signing ID without its version.
var interpreters = map[string]bool{
	// Shells.
	"bash": true, "zsh": true, "sh": true, "dash": true, "ksh": true, "csh": true, "tcsh": true, "fish": true, "nu": true, "pwsh": true, "powershell": true,
	// Languages.
	"python": true, "pypy": true, "perl": true, "ruby": true, "node": true, "deno": true, "bun": true, "php": true, "lua": true, "luajit": true,
	"tclsh": true, "wish": true, "expect": true, "awk": true, "gawk": true, "java": true, "jsc": true, "rscript": true,
	// AppleScript.
	"osascript": true,
}

var (
	// linkerSuffix is what ad-hoc signing appends to the identifier.
	linkerSuffix = regexp.MustCompile(`-[0-9a-f]{40}$`)
	version      = regexp.MustCompile(`[-_.0-9]+$`)
)

// IsInterpreter reports whether signingID names a shell or an interpreter,
// from any vendor and in any version: com.apple.python3, org.python.python
// and python3.12-<hash> are all Python. It can refuse an unrelated program
// that happens to share a name, which is the safe direction.
func IsInterpreter(signingID string) bool {
	id := linkerSuffix.ReplaceAllString(strings.ToLower(signingID), "")
	id = version.ReplaceAllString(id, "")
	return interpreters[id[strings.LastIndexByte(id, '.')+1:]]
}
