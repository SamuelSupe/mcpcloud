package providers

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestStorageMetadataDropsSecrets(t *testing.T) {
	b, _ := json.Marshal(shared.StorageMetadata(map[string]any{"name": "bucket", "privateKey": "hidden", "properties": map[string]any{"publicAccess": "None", "metadata": map[string]any{"token": "hidden"}}}))
	if strings.Contains(string(b), "hidden") || !strings.Contains(string(b), "publicAccess") {
		t.Fatal(string(b))
	}
}
