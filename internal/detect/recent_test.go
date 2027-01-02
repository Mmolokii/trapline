package detect

import (
	"maps"
	"testing"
)

func TestRecent(t *testing.T) {
	var r recent[string, int]
	if _, ok := r.get("a"); ok {
		t.Error("empty, but has a")
	}
	r.set("a", 1, 2)
	r.set("b", 2, 2)
	r.set("a", 3, 2) // now b is the oldest
	r.change("a", 4)
	r.set("c", 5, 2)
	if got := maps.Collect(r.all()); !maps.Equal(got, map[string]int{"a": 4, "c": 5}) {
		t.Errorf("%v", got)
	}
	r.drop("c")
	r.set("d", 6, 2)
	r.set("e", 7, 2)
	if got := maps.Collect(r.all()); !maps.Equal(got, map[string]int{"d": 6, "e": 7}) {
		t.Errorf("%v", got)
	}
	// Trimming the order keeps the ones whose value was changed.
	r.change("d", 8)
	for range 9 {
		r.set("e", 9, 2)
	}
	r.set("f", 10, 2)
	if got := maps.Collect(r.all()); !maps.Equal(got, map[string]int{"e": 9, "f": 10}) || len(r.order) > 4 {
		t.Errorf("%v, %d in order", got, len(r.order))
	}
	for range r.all() {
		break
	}
}
