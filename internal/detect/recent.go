package detect

import (
	"iter"
	"slices"
)

// recent is a map that keeps only the newest entries. Its memory and the time
// each call takes, on average, don't depend on how often it is written to.
type recent[K comparable, V any] struct {
	m     map[K]numbered[V]
	order []turn[K] // oldest first; most of them may have been replaced or dropped
	n     uint64
}

type numbered[V any] struct {
	v V
	n uint64
}

type turn[K comparable] struct {
	k K
	n uint64
}

func (r *recent[K, V]) get(k K) (V, bool) {
	e, ok := r.m[k]
	return e.v, ok
}

// set adds k, or makes it the newest, and drops the oldest if there are more
// than limit.
func (r *recent[K, V]) set(k K, v V, limit int) {
	if r.m == nil {
		r.m = map[K]numbered[V]{}
	}
	r.n++
	r.m[k] = numbered[V]{v, r.n}
	r.order = append(r.order, turn[K]{k, r.n})
	for len(r.m) > limit {
		if old := r.order[0]; r.m[old.k].n == old.n {
			delete(r.m, old.k)
		}
		r.order = r.order[1:]
	}
	if len(r.order) > 2*limit {
		r.order = slices.DeleteFunc(r.order, func(o turn[K]) bool { return r.m[o.k].n != o.n })
	}
}

// change gives k, which is there, another value. It gets no newer.
func (r *recent[K, V]) change(k K, v V) { r.m[k] = numbered[V]{v, r.m[k].n} }

func (r *recent[K, V]) drop(k K) { delete(r.m, k) }

// all yields every entry, in no order. Entries can be changed and dropped
// meanwhile.
func (r *recent[K, V]) all() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		for k, e := range r.m {
			if !yield(k, e.v) {
				return
			}
		}
	}
}
