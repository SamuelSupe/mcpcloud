// Package lazyregexp defers the cost of compiling large, rarely used
// identifier patterns until a request needs them. Counted repetitions expand
// into many instructions even for a provider that is never configured.
package lazyregexp

import (
	"regexp"
	"sync"
)

type Regexp struct {
	load func() *regexp.Regexp
}

// New takes a fixed expression, with the same syntax as regexp.MustCompile.
// Concurrent first matches share one compilation.
func New(expr string) Regexp {
	return Regexp{load: sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(expr)
	})}
}

func (r Regexp) MatchString(s string) bool {
	return r.load().MatchString(s)
}
