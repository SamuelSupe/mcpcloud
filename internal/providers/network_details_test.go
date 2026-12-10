package providers

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestNetworkTopologyDropsSecretsRecursively(t *testing.T) {
	input := map[string]any{"name": "lb", "password": "secret", "properties": map[string]any{"backendAddressPools": []any{map[string]any{"id": "pool", "clientSecret": "hidden"}}, "customData": "hidden"}, "metadata": map[string]any{"token": "hidden"}}
	encoded, _ := json.Marshal(shared.SafeTopology(input))
	text := string(encoded)
	if strings.Contains(text, "secret") || strings.Contains(text, "hidden") || !strings.Contains(text, "pool") {
		t.Fatal(text)
	}
}

func TestSecurityTopologyPreservesRulesWithoutSecrets(t *testing.T) {
	input := map[string]any{"properties": map[string]any{"securityRules": []any{map[string]any{"name": "http", "properties": map[string]any{"priority": float64(100), "destinationPortRange": "80", "sourceAddressPrefix": "*", "access": "Allow", "clientSecret": "hidden"}}}}, "allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []any{"80"}}}, "targetTags": []any{"http"}}
	encoded, _ := json.Marshal(shared.SafeTopology(input))
	for _, expected := range []string{"securityRules", "priority", "destinationPortRange", "sourceAddressPrefix", "allowed", "targetTags"} {
		if !strings.Contains(string(encoded), expected) {
			t.Fatal(string(encoded))
		}
	}
	if strings.Contains(string(encoded), "hidden") {
		t.Fatal(string(encoded))
	}
}
