package bait

import (
	"errors"
	"fmt"

	"github.com/Mmolokii/trapline/internal/config"
)

// Failure is a planned decoy the writer couldn't plant. The writer rolls
// back; Left lists anything the rollback couldn't remove, which Plant records
// in the manifest so remove can retry it (#79). Empty Left means nothing of
// the decoy is on disk.
type Failure struct {
	Category config.Category
	Decoy    string
	Err      error
	Left     []Entry
}

// PlantResult is what Plant did.
type PlantResult struct {
	Planted  []Planted
	Skips    []Skip
	Failures []Failure
}

// Plant plans against the manifest and writes every planned decoy. The
// manifest is saved after each decoy, so a crash never loses the record of a
// file that was created. Decoys already in the manifest are skipped, so
// running Plant again changes nothing.
func Plant(p Planner, w Writer, m *Manifest, save func(Manifest) error) (PlantResult, error) {
	if p.Home != w.Home {
		return PlantResult{}, fmt.Errorf("planner home %s and writer home %s differ", p.Home, w.Home)
	}
	if m.Home != "" && m.Home != p.Home {
		return PlantResult{}, fmt.Errorf("baits are planted for %s; run `trapline baits remove` before planting for %s", m.Home, p.Home)
	}
	p.Planted = map[string]bool{}
	for _, b := range m.Baits {
		p.Planted[b.Decoy] = true
	}
	plan, err := p.Plan()
	if err != nil {
		return PlantResult{}, err
	}
	res := PlantResult{Skips: plan.Skips}
	for _, it := range plan.Items {
		entries, err := w.Write(it)
		if err != nil {
			f := Failure{Category: it.Category, Decoy: it.Decoy, Err: err}
			var rb *RollbackError
			if errors.As(err, &rb) {
				f.Left = rb.Left
				m.Home, m.UID = p.Home, w.UID
				m.Baits = append(m.Baits, Planted{Category: it.Category, Decoy: it.Decoy, Severity: it.Severity, Root: it.Root, PlantedAt: p.Now.UTC(), Entries: rb.Left, Incomplete: true})
				if serr := save(*m); serr != nil {
					res.Failures = append(res.Failures, f)
					return res, fmt.Errorf("%s left files on disk and the manifest recording them couldn't be saved: %w", it.Decoy, serr)
				}
			}
			res.Failures = append(res.Failures, f)
			continue
		}
		pl := Planted{Category: it.Category, Decoy: it.Decoy, Severity: it.Severity, Root: it.Root, PlantedAt: p.Now.UTC(), Entries: entries}
		m.Home, m.UID = p.Home, w.UID
		m.Baits = append(m.Baits, pl)
		if err := save(*m); err != nil {
			m.Baits = m.Baits[:len(m.Baits)-1]
			if left := leftovers(w.Remove(entries)); len(left) > 0 {
				return res, &RollbackError{Err: fmt.Errorf("saving the manifest failed, and removing %s again failed too: %w", it.Decoy, err), Left: left}
			}
			return res, fmt.Errorf("saving the manifest failed, so %s was removed again: %w", it.Decoy, err)
		}
		res.Planted = append(res.Planted, pl)
	}
	return res, nil
}

// RemoveReport is what RemoveAll did.
type RemoveReport struct {
	// Results has one outcome per manifest entry.
	Results []RemoveResult
	// Residue lists entries Trapline created that are still on disk after
	// removal (a directory the user put files in, or a failure). Empty means
	// nothing Trapline created is left.
	Residue []CheckResult
}

// RemoveAll removes every planted entry, then checks every manifest path
// again (without following symlinks) for anything of ours that remains. The
// manifest keeps what remains and anything it couldn't account for, so a
// later remove can retry it; it forgets only entries that are gone or
// verified to be something else.
func RemoveAll(w Writer, m *Manifest, save func(Manifest) error) (RemoveReport, error) {
	if m.Home != "" && m.Home != w.Home {
		return RemoveReport{}, fmt.Errorf("baits are planted for %s, not %s", m.Home, w.Home)
	}
	entries := m.Entries()
	rep := RemoveReport{Results: w.Remove(entries)}
	remaining := map[Entry]bool{}
	for _, c := range w.Check(entries) {
		if c.State.Ours() || c.State.Unresolved() {
			rep.Residue = append(rep.Residue, c)
			remaining[c.Entry] = true
		}
	}
	var keep []Planted
	for _, b := range m.Baits {
		var left []Entry
		for _, e := range b.Entries {
			if remaining[e] {
				left = append(left, e)
			}
		}
		if len(left) > 0 {
			b.Entries = left
			keep = append(keep, b)
		}
	}
	m.Baits = keep
	if len(keep) == 0 {
		m.Home, m.UID = "", 0
	}
	if len(entries) == 0 {
		return rep, nil
	}
	return rep, save(*m)
}
