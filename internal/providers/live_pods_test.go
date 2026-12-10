package providers

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestPodProjectionDropsEnvironmentSecretsAndReturnsContinuation(t *testing.T) {
	fixture := `{"metadata":{},"items":[{"metadata":{"name":"pod","namespace":"system","uid":"uid","annotations":{"password":"hidden"}},"spec":{"nodeName":"node","containers":[{"env":[{"name":"TOKEN","value":"hidden"}],"envFrom":[{"secretRef":{"name":"hidden"}}]}]},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],"containerStatuses":[{"ready":true,"restartCount":2,"state":{"waiting":{"message":"hidden"}}}]}}]}`
	for _, cloud := range []model.Provider{model.ProviderAzure, model.ProviderGCP} {
		page, err := shared.DecodeLivePods(strings.NewReader(fixture), cloud, "profile", "scope", "region", "cluster", provider.NativeRequest{})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("Pod projection: %v", err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["ready"] != "True" || attrs["ready_containers"] != 1 || attrs["restart_count"] != 2 {
			t.Fatal("Pod status lost")
		}
		raw, _ := json.Marshal(page)
		if strings.Contains(string(raw), "hidden") || strings.Contains(string(raw), "envFrom") {
			t.Fatal("Pod configuration leaked")
		}
		if page, err := shared.DecodeLivePods(strings.NewReader(strings.Replace(fixture, `"metadata":{}`, `"metadata":{"continue":"next"}`, 1)), cloud, "profile", "scope", "region", "cluster", provider.NativeRequest{}); err != nil || page.NextToken == "" {
			t.Fatal("Pod continuation not returned")
		}
	}
}
