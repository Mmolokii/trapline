package source

import (
	"encoding/json"
	"testing"
)

func TestStateNamesRoundTrip(t *testing.T) {
	for s := StateStarting; s <= StateStopped; s++ {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatalf("%v.MarshalText(): %v", s, err)
		}
		var back State
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("UnmarshalText(%q) = %v, %v; want %v", b, back, err, s)
		}
	}
}

func TestInvalidState(t *testing.T) {
	bad := State(99)
	if bad.String() != "state(99)" {
		t.Errorf("String() = %q", bad.String())
	}
	if _, err := bad.MarshalText(); err == nil {
		t.Error("MarshalText on invalid state: want error")
	}
	var s State
	if err := s.UnmarshalText([]byte("on-fire")); err == nil {
		t.Error("UnmarshalText(on-fire): want error")
	}
}

func TestProtecting(t *testing.T) {
	want := map[State]bool{
		StateStarting: false, StateHealthy: true, StateDegraded: true,
		StateFailed: false, StateStopped: false,
	}
	for s, w := range want {
		if s.Protecting() != w {
			t.Errorf("%v.Protecting() = %v, want %v", s, s.Protecting(), w)
		}
	}
}

func TestHealthJSON(t *testing.T) {
	b, err := json.Marshal(Health{State: StateFailed, Reason: ReasonFDAMissing, Detail: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["state"] != "failed" || raw["reason"] != "fda-missing" {
		t.Errorf("Health JSON = %s", b)
	}
}
