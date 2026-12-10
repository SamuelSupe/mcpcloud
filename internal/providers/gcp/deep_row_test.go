package gcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestGCPEmptyScopeFailsClosedBeforeSDKAccess(t *testing.T) {
	a := &gcpAdapter{name: "gcp-prod"}
	if got := shared.CapabilityForSource(a.Capabilities(), model.SourceAuditPosture).Status; got != "not_configured" {
		t.Fatalf("empty GCP audit_posture status = %q, want not_configured", got)
	}
	spec := shared.DeepDetailCatalog[model.ProviderGCP][0]
	_, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: spec.Operation, Params: map[string]any{"project_id": "project-a", "instance": "db-1"}})
	if !shared.HasProviderErrorCode(err, "capability_unavailable") {
		t.Fatalf("empty GCP deep detail err = %#v, want capability_unavailable", err)
	}
}

func TestGCPDeepAndInstanceDetailRows(t *testing.T) {
	gcp := &gcpAdapter{name: "gcp-prod"}
	var sql gcpSQLDetailResponse
	if err := json.Unmarshal([]byte(`{"name":"db-1","state":"RUNNABLE","region":"us-east1","databaseVersion":"POSTGRES_15","diskEncryptionConfiguration":{"kmsKeyName":"projects/p/locations/l/keyRings/r/cryptoKeys/k"},"settings":{"backupConfiguration":{"enabled":true,"transactionLogRetentionDays":7}} ,"password":"must-not-leak","connectionString":"must-not-leak"}`), &sql); err != nil {
		t.Fatal(err)
	}
	sqlRow := gcp.gcpSQLDetailRow(sql, "project-a")
	sqlPosture := sqlRow["attributes"].(map[string]any)["posture"].(map[string]any)
	if sqlPosture["customer_managed_encryption_key_enabled"] != true {
		t.Fatalf("GCP SQL posture = %#v, want CMEK posture", sqlPosture)
	}
	if _, old := sqlPosture["encryption_enabled"]; old {
		t.Fatalf("GCP SQL posture = %#v, must not expose ambiguous encryption_enabled", sqlPosture)
	}
	shared.AssertDeepDetailRowSafe(t, sqlRow, "gcp", "project_id", "project-a")

	var gcpDetail gcpInstanceDetailResponse
	if err := json.Unmarshal([]byte(`{"id":"123","name":"web-1","status":"RUNNING","zone":"us-east1-a","machineType":"zones/us-east1-a/machineTypes/e2","creationTimestamp":"2026-01-02T03:04:05Z","labels":{"env":"test"},"userData":"admin-password"}`), &gcpDetail); err != nil {
		t.Fatal(err)
	}
	gcpRow := gcp.gcpInstanceDetailRow(gcpDetail, "project-a", "us-east1-a")
	shared.AssertDetailRowSafe(t, gcpRow, "gcp", "project_id", "project-a")
	if gcpRow["id"] != "123" || gcpRow["kind"] != "instance" || gcpRow["state"] != "running" || gcpRow["native"].(map[string]any)["instance_type"] != "e2" {
		t.Fatalf("GCP detail row = %#v, want stable instance fields", gcpRow)
	}
}
