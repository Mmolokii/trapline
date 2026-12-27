package policy

import (
	"strings"
	"sync"

	"github.com/Mmolokii/trapline/internal/event"
)

// Identity is a program's code-signing identity.
type Identity struct {
	SigningID string
	TeamID    string
	CDHash    string
}

// Self recognises Trapline's own processes, whose opens of baits (planting,
// removing, checking) must never be incidents. A process is Trapline if:
//
//   - its (PID, pidversion) was registered (the daemon and the processes it
//     starts; pidversion rules out a reused PID, ADR 0003);
//   - or it's signed with Trapline's signing ID and team ID (from M7);
//   - or it's exactly Trapline's build (cdhash), for unsigned and ad-hoc
//     builds: any program can claim the identifier "trapline", but not the
//     hash of our binary.
//
// The last two need the hardened runtime. Without it anyone can start our
// program with a library of their own in it, which would then read baits as
// Trapline.
//
// A process that has a signature which is no longer valid is never Trapline,
// even if registered: something changed its code while it ran.
type Self struct {
	id   Identity
	mu   sync.Mutex
	pids map[int]uint32
}

// NewSelf returns a Self for a program with identity id.
func NewSelf(id Identity) *Self { return &Self{id: id, pids: map[int]uint32{}} }

// Add registers one of Trapline's processes.
func (s *Self) Add(pid int, pidversion uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pids[pid] = pidversion
}

// Remove forgets a process that exited.
func (s *Self) Remove(pid int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pids, pid)
}

// Is reports whether p is one of Trapline's processes.
func (s *Self) Is(p event.Process) bool {
	if p.SigningID != "" && !p.SignatureValid {
		return false
	}
	s.mu.Lock()
	v, ok := s.pids[p.PID]
	s.mu.Unlock()
	if ok && v == p.PIDVersion {
		return true
	}
	if !p.SignatureValid || !p.Hardened {
		return false // no identity to compare, or one that anyone can borrow
	}
	if s.id.TeamID != "" && p.TeamID == s.id.TeamID && s.id.SigningID != "" && p.SigningID == s.id.SigningID {
		return true
	}
	return s.id.CDHash != "" && strings.EqualFold(p.CDHash, s.id.CDHash)
}
