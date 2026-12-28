// Package learning sums up which programs touched decoys, so that the user
// can decide what to allow before enforcing mode freezes it.
package learning

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Mmolokii/trapline/internal/audit"
	"github.com/Mmolokii/trapline/internal/config"
	"github.com/Mmolokii/trapline/internal/event"
	"github.com/Mmolokii/trapline/internal/policy"
	"github.com/Mmolokii/trapline/internal/respond"
)

// Advice is what to do about a program. None of the values says a program is
// safe: malware can be signed and notarized too.
type Advice string

const (
	// Investigate means nothing vouches for the program, or it did something no
	// ordinary program does.
	Investigate Advice = "investigate"
	// Interpreter is a shell or interpreter, which can't be allowed. What
	// matters is the script it ran.
	Interpreter Advice = "interpreter"
	// Review is signed software that can be allowed, if the user knows it and
	// it has a reason to read their files.
	Review Advice = "review"
)

var order = map[Advice]int{Investigate: 0, Interpreter: 1, Review: 2}

// Program is what one program did, by code-signing identity. An unsigned
// program has none, so it goes by its path, which proves nothing.
type Program struct {
	SigningID      string `json:"signing_id,omitempty"`
	TeamID         string `json:"team_id,omitempty"`
	PlatformBinary bool   `json:"platform_binary,omitempty"`
	// CDHash is set for an ad-hoc signed program: each build is its own.
	CDHash         string `json:"cdhash,omitempty"`
	SignatureValid bool   `json:"signature_valid"`
	// Executable is where the program last ran from.
	Executable string `json:"executable"`

	Touches int            `json:"touches"`
	Kinds   map[string]int `json:"kinds"`  // read, copy, write, …
	Decoys  map[string]int `json:"decoys"` // by category/decoy
	Freezes int            `json:"freezes"`
	// Tampered counts the times it tried to wake a frozen process.
	Tampered int       `json:"tampered,omitempty"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`

	Advice Advice `json:"advice"`
	Reason string `json:"reason"`

	// untrusted means learning mode froze it.
	untrusted bool
	// process is it, the last time.
	process event.Process
}

// Report is what touched decoys in a period.
type Report struct {
	// Programs are the ones that aren't allowed now, those to look into
	// first.
	Programs []Program
	// Allowed counts the touches by programs that are.
	Allowed int
	// Skipped counts the lines of the log that couldn't be read.
	Skipped int
}

// Reader is an audit log.
type Reader interface {
	Read(visit func(r audit.Record, line []byte) error) (skipped int, err error)
}

// identity tells programs apart. Only an unsigned program's path is in it.
type identity struct {
	signingID, teamID, cdhash, path string
	platform, valid                 bool
}

func identify(p event.Process) identity {
	id := identity{signingID: p.SigningID, teamID: p.TeamID, platform: p.PlatformBinary, valid: p.SignatureValid}
	if p.SigningID == "" {
		return identity{path: p.Executable}
	}
	if !p.PlatformBinary && p.TeamID == "" {
		id.cdhash = strings.ToLower(p.CDHash) // anyone can claim the signing ID
	}
	return id
}

// Build sums up the detections in log from since on. A program that allow
// allows now is only counted, even if it wasn't allowed then.
func Build(log Reader, since time.Time, allow policy.Allowlist) (Report, error) {
	var out Report
	programs := map[identity]*Program{}
	var err error
	out.Skipped, err = log.Read(func(r audit.Record, _ []byte) error {
		if r.Kind != audit.KindDetection || r.Detection == nil || r.Time.Before(since) {
			return nil
		}
		tampered := r.Category == respond.CategoryTamper
		if !tampered && allowed(r.Process, allow) {
			out.Allowed++
			return nil
		}
		id := identify(r.Process)
		p := programs[id]
		if p == nil {
			p = &Program{
				SigningID: id.signingID, TeamID: id.teamID, PlatformBinary: id.platform, CDHash: id.cdhash, SignatureValid: id.valid,
				Kinds: map[string]int{}, Decoys: map[string]int{}, First: r.Time,
			}
			programs[id] = p
		}
		p.add(r, tampered)
		return nil
	})
	if err != nil {
		return Report{}, err
	}
	for _, p := range programs {
		p.Advice, p.Reason = p.advise()
		out.Programs = append(out.Programs, *p)
	}
	slices.SortFunc(out.Programs, func(a, b Program) int {
		return cmp.Or(
			cmp.Compare(order[a.Advice], order[b.Advice]),
			cmp.Compare(b.Touches, a.Touches),
			b.Last.Compare(a.Last),
			cmp.Compare(a.SigningID, b.SigningID),
			cmp.Compare(a.Executable, b.Executable),
			cmp.Compare(a.CDHash, b.CDHash),
		)
	})
	return out, nil
}

// allowed says whether enforcing mode would leave p alone.
func allowed(p event.Process, allow policy.Allowlist) bool {
	s := policy.Subject{Process: p, Severity: policy.SeverityFreeze}
	return policy.Decide(s, config.ModeEnforcing, allow).Action == policy.ActionObserve
}

func (p *Program) add(r audit.Record, tampered bool) {
	if r.Time.Before(p.First) {
		p.First = r.Time
	}
	if !r.Time.Before(p.Last) {
		p.Last, p.Executable, p.process = r.Time, r.Process.Executable, r.Process
	}
	if d := r.Decision; d != nil && d.Action == policy.ActionFreeze {
		p.Freezes++
		p.untrusted = p.untrusted || d.Mode == config.ModeLearning
	}
	if tampered {
		p.Tampered++
		return
	}
	p.Touches++
	p.Kinds[r.Detection.Kind]++
	p.Decoys[r.Category+"/"+r.Decoy]++
}

// DecoyNames are the decoys it touched, in order.
func (p Program) DecoyNames() []string { return slices.Sorted(maps.Keys(p.Decoys)) }

func (p Program) advise() (Advice, string) {
	_, err := policy.RuleFor(p.process, "report")
	switch {
	case p.Tampered > 0:
		return Investigate, "it tried to wake a process that Trapline had frozen"
	case p.SigningID == "":
		return Investigate, "it isn't signed, so nothing says who made it, and it can't be allowed"
	case !p.SignatureValid:
		return Investigate, "its code no longer matched its signature, so it can't be allowed"
	case errors.Is(err, policy.ErrInterpreter):
		return Interpreter, "it runs scripts, and allowing it would allow all of them. Find out which script it was"
	case err != nil:
		return Investigate, "it can't be allowed: " + err.Error()
	case p.CDHash != "":
		return Investigate, "nothing says who made it. Only this exact build could be allowed, until its next update"
	case p.untrusted:
		return Investigate, "it's signed, but Apple hasn't notarized it, or that couldn't be confirmed"
	}
	return Review, "it's signed. That doesn't make it safe: allow it only if you know it and it has a reason to read all your files, as backup, sync and antivirus software does"
}

// KindNames are the kinds of touch, in order.
func (p Program) KindNames() []string { return slices.Sorted(maps.Keys(p.Kinds)) }
