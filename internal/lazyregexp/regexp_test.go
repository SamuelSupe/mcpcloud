package lazyregexp

import (
	"strings"
	"sync"
	"testing"
)

func TestConcurrentFirstMatch(t *testing.T) {
	short := New(`^[a-z][a-z0-9-]{0,127}$`)
	long := New(`^[a-z][a-z0-9_/]{0,255}$`)
	start := make(chan struct{})
	var group sync.WaitGroup
	for i := range 32 {
		group.Go(func() {
			<-start
			n := 127 + i%4
			if got := short.MatchString(strings.Repeat("x", n)); got != (n <= 128) {
				t.Errorf("short identifier of length %d matched %t", n, got)
			}
			if !long.MatchString("a/"+strings.Repeat("x", n)) || long.MatchString("a-b") {
				t.Error("long identifier used the wrong character set")
			}
		})
	}
	close(start)
	group.Wait()
}
