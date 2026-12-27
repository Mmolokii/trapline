package eslogger

import "bytes"

// global_seq_num counts the events macOS had for this eslogger. It goes up
// by one with every line, so a gap means that events were lost before
// eslogger could print them (es_message_t, in Apple's ESMessage.h).
var globalSeqKey = []byte(`"global_seq_num":`)

// sequence finds the gaps in one run of eslogger.
type sequence struct {
	last    uint64
	started bool
	skipped uint64 // lines dropped without reading their number
}

// lost returns how many events are missing between the line before and this
// one. A line without a number changes nothing: if it matters, the decoder
// reports it.
func (s *sequence) lost(line []byte) uint64 {
	n, ok := number(line, globalSeqKey)
	if !ok {
		return 0
	}
	var gap uint64
	if s.started && n > s.last+1 {
		gap = n - s.last - 1
		gap -= min(gap, s.skipped)
	}
	s.last, s.started, s.skipped = n, true, 0
	return gap
}

// number reads the number after a key, given as `"name":`. In JSON those
// bytes can't occur inside a string, where a '"' is escaped.
func number(line, key []byte) (uint64, bool) {
	i := bytes.Index(line, key)
	if i < 0 {
		return 0, false
	}
	const maxDigits = 19 // more could overflow
	var n uint64
	digits := 0
	for _, c := range line[i+len(key):] {
		if c < '0' || c > '9' {
			break
		}
		if digits++; digits > maxDigits {
			return 0, false
		}
		n = n*10 + uint64(c-'0')
	}
	return n, digits > 0
}
