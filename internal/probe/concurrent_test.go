package probe

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type slowProbeReader struct {
	delay     time.Duration
	active    atomic.Int64
	maxActive atomic.Int64
}

func (r *slowProbeReader) NativeReadWithID(ctx context.Context, _ string, profile string, _ provider.NativeRequest) (provider.Page, error) {
	cur := r.active.Add(1)
	for {
		prev := r.maxActive.Load()
		if cur <= prev || r.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer r.active.Add(-1)
	select {
	case <-time.After(r.delay):
	case <-ctx.Done():
		return provider.Page{}, ctx.Err()
	}
	return provider.Page{
		Rows: []map[string]any{{
			"provider": "aws",
			"profile":  profile,
			"scope":    map[string]any{"account_id": "123456789012"},
		}},
		Scanned:  1,
		Requests: 1,
	}, nil
}

func TestProbeRunnerConcurrentPreservesSortedOrderAndCapsConcurrency(t *testing.T) {
	adapters := make([]provider.Adapter, 0, 8)
	names := make([]string, 0, 8)
	for i := 7; i >= 0; i-- {
		name := fmt.Sprintf("prof-%02d", i)
		names = append(names, name)
		adapters = append(adapters, newProbeTestAdapter(name, model.ProviderAWS, "account", "123456789012"))
	}
	reg, err := provider.NewRegistry(adapters...)
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	reader := &slowProbeReader{delay: 25 * time.Millisecond}
	runner := NewRunner(reg, reader)
	runner.SetConcurrency(4)

	started := time.Now()
	report, err := runner.Run(context.Background(), names)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Status != StatusReady || len(report.Profiles) != 8 {
		t.Fatalf("unexpected report: status=%s len=%d", report.Status, len(report.Profiles))
	}
	for i, p := range report.Profiles {
		want := fmt.Sprintf("prof-%02d", i)
		if p.Profile != want || p.Status != StatusReady {
			t.Fatalf("profile[%d]=%s (%s), want %s (ready)", i, p.Profile, p.Status, want)
		}
	}
	if maxAct := reader.maxActive.Load(); maxAct < 2 || maxAct > 4 {
		t.Fatalf("max concurrent probes = %d, want in [2, 4]", maxAct)
	}
	if elapsed >= 175*time.Millisecond {
		t.Fatalf("concurrent probe took %v, expected speedup over 200ms sequential", elapsed)
	}
}

func BenchmarkProbe8Profiles(b *testing.B) {
	for _, conc := range []int{1, 8} {
		b.Run(fmt.Sprintf("concurrency_%d", conc), func(b *testing.B) {
			adapters := make([]provider.Adapter, 8)
			names := make([]string, 8)
			for i := range 8 {
				name := fmt.Sprintf("prof-%02d", i)
				names[i] = name
				adapters[i] = newProbeTestAdapter(name, model.ProviderAWS, "account", "123456789012")
			}
			reg, err := provider.NewRegistry(adapters...)
			if err != nil {
				b.Fatal(err)
			}
			runner := NewRunner(reg, &slowProbeReader{delay: 5 * time.Millisecond})
			runner.SetConcurrency(conc)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := runner.Run(context.Background(), names); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
