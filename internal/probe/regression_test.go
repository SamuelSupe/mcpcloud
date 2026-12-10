package probe

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/engine"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type gcpFolderStubAdapter struct {
	name   string
	folder string
}

func (a gcpFolderStubAdapter) Provider() model.Provider { return model.ProviderGCP }
func (a gcpFolderStubAdapter) Profile() string          { return a.name }
func (a gcpFolderStubAdapter) Capabilities() []provider.Capability {
	return []provider.Capability{{Source: model.SourceResources, Operations: []string{"gcp.cloudasset.search_all_resources"}}}
}
func (a gcpFolderStubAdapter) Operations() []provider.Operation {
	return []provider.Operation{{Name: "gcp.cloudasset.search_all_resources", Provider: model.ProviderGCP, Service: "cloudasset"}}
}
func (a gcpFolderStubAdapter) Readiness(context.Context) model.ProfileStatus {
	return model.ProfileStatus{
		Name:     a.name,
		Provider: model.ProviderGCP,
		Ready:    true,
		Status:   "ready",
		Scopes:   map[string]any{"asset_scope": a.folder},
	}
}
func (a gcpFolderStubAdapter) ConfiguredScopesFor(model.Source) []string { return []string{a.folder} }
func (a gcpFolderStubAdapter) Query(context.Context, provider.QueryRequest) (provider.Page, error) {
	return provider.Page{}, nil
}
func (a gcpFolderStubAdapter) NativeRead(_ context.Context, req provider.NativeRequest) (provider.Page, error) {
	return provider.Page{
		Requests: 1,
		Scanned:  1,
		Rows: []map[string]any{{
			"id":     "//compute.googleapis.com/projects/p1/zones/us-central1-a/instances/vm-1",
			"region": "us-central1",
			"scope":  map[string]any{"project_id": "123456789012", "folder_ids": []string{a.folder}},
		}},
	}, nil
}

func TestProbeRunnerRespectsMaxPageSizeAndVerifiesGCPFolders(t *testing.T) {
	reg, err := provider.NewRegistry(gcpFolderStubAdapter{name: "gcp-folder", folder: "folders/456"})
	if err != nil {
		t.Fatal(err)
	}

	limits := config.Default().Limits
	limits.MaxPageSize = 25 // < default probePageSize (100)
	eng := engine.New(reg, limits)

	runner := NewRunner(reg, eng)
	runner.SetMaxPageSize(limits.MaxPageSize)

	report, err := runner.Run(context.Background(), []string{"gcp-folder"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if report.Status != StatusReady || len(report.Profiles) != 1 || !report.Profiles[0].ScopeVerified {
		t.Fatalf("expected GCP folder profile ready with MaxPageSize=25, got %+v", report)
	}
}

type panickingReportRunner struct {
	mu      sync.Mutex
	panics  int
	started chan struct{}
	release chan struct{}
}

func (p *panickingReportRunner) Profiles() []string { return []string{"p1"} }
func (p *panickingReportRunner) Run(context.Context, []string) (Report, error) {
	p.mu.Lock()
	p.panics++
	n := p.panics
	p.mu.Unlock()
	if n == 1 {
		close(p.started)
		<-p.release
		panic("readiness boom")
	}
	return Report{Status: StatusReady}, nil
}

func TestProbeCoordinatorPanicDoesNotDeadlockReadyz(t *testing.T) {
	runner := &panickingReportRunner{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	coord := NewCoordinator(runner, time.Minute, 5*time.Second)

	var wg sync.WaitGroup
	wg.Go(func() {
		defer func() { _ = recover() }()
		_, _ = coord.Current(context.Background())
	})
	<-runner.started

	// Launch a concurrent waiter that blocks on <-wait while leader panics.
	waiterErr := make(chan error, 1)
	waiterStatus := make(chan string, 1)
	wg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		rep, err := coord.Current(ctx)
		waiterStatus <- rep.Status
		waiterErr <- err
	})
	// Allow waiter to enter the refreshing branch.
	time.Sleep(10 * time.Millisecond)
	close(runner.release)
	wg.Wait()

	if err := <-waiterErr; err != nil {
		t.Fatalf("waiter deadlocked or failed after leader panic: %v", err)
	}
	if st := <-waiterStatus; st != StatusReady {
		t.Fatalf("waiter status after recovery = %q, want ready", st)
	}
}
