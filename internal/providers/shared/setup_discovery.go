package shared

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sync"
	"time"
)

// SetupDiscovery contains candidates, never an allowlist. Lists are limited to
// one response; callers must explicitly select scopes before saving a profile.
type SetupDiscovery struct {
	Scopes     []string
	Region     string
	Incomplete bool
}

// SetupDiscoverer discovers candidate scope IDs for one compiled cloud provider.
type SetupDiscoverer func(ctx context.Context, p config.Profile) (SetupDiscovery, error)

var (
	SetupDiscoverersMu sync.RWMutex
	SetupDiscoverers   = map[model.Provider]SetupDiscoverer{}
)

// RegisterSetupDiscoverer registers a provider-specific setup discoverer.
func RegisterSetupDiscoverer(cloud model.Provider, fn SetupDiscoverer) {
	SetupDiscoverersMu.Lock()
	SetupDiscoverers[cloud] = fn
	SetupDiscoverersMu.Unlock()
}

// DiscoverSetup reuses provider credentials for fixed read-only identity APIs.
// Huawei projects are entered manually from the API Credentials console.
func DiscoverSetup(ctx context.Context, p config.Profile) (SetupDiscovery, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	result, err := discoverSetup(ctx, p)
	if err != nil {
		return SetupDiscovery{}, fmt.Errorf("scope discovery failed; enter scope IDs manually")
	}
	valid := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	scopes := make([]string, 0, len(result.Scopes))
	for _, id := range result.Scopes {
		if valid.MatchString(id) && !slices.Contains(scopes, id) {
			scopes = append(scopes, id)
		}
	}
	result.Scopes = scopes
	return result, nil
}

func discoverSetup(ctx context.Context, p config.Profile) (SetupDiscovery, error) {
	SetupDiscoverersMu.RLock()
	fn, ok := SetupDiscoverers[p.Provider]
	SetupDiscoverersMu.RUnlock()
	if !ok {
		return SetupDiscovery{}, fmt.Errorf("unsupported provider")
	}
	return fn(ctx, p)
}

// setupGet never follows redirects or pagination links supplied by an API.
func SetupGet(ctx context.Context, client *http.Client, url, token string, result any) error {
	bounded := *client
	bounded.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := bounded.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("discovery HTTP status %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 {
		return fmt.Errorf("discovery response exceeds limit")
	}
	return json.Unmarshal(data, result)
}

type SetupContextTransport struct {
	Ctx  context.Context
	Next http.RoundTripper
}

func (t SetupContextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.Next.RoundTrip(r.Clone(t.Ctx))
}
