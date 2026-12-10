package huawei

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	ecsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/ecs/v2/model"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestHuaweiCredentialsCachedAndRedirectDisabled(t *testing.T) {
	t.Setenv("HUAWEICLOUD_SDK_AK", "hw-ak")
	t.Setenv("HUAWEICLOUD_SDK_SK", "hw-sk")

	hw := newHuaweiAdapter("hw", config.Profile{Provider: model.ProviderHuawei, Credential: config.Credential{Source: "env"}})
	bc1, err := hw.huaweiBasicCredential("op", "proj-1")
	if err != nil {
		t.Fatalf("hw basic1: %v", err)
	}
	bc2, err := hw.huaweiBasicCredential("op", "proj-1")
	if err != nil || bc1 == bc2 || bc1.AK != bc2.AK || bc1.ProjectId != bc2.ProjectId {
		t.Fatalf("hw basic credential must return isolated copies from cache: %p vs %p err=%v", bc1, bc2, err)
	}
	bc1.ProjectId = "mutated"
	if bc2.ProjectId != "proj-1" {
		t.Fatalf("mutating one basic credential copy leaked to another: %q", bc2.ProjectId)
	}
	gc1, err := hw.huaweiGlobalCredential("op")
	if err != nil {
		t.Fatalf("hw global1: %v", err)
	}
	gc2, err := hw.huaweiGlobalCredential("op")
	if err != nil || gc1 == gc2 || gc1.AK != gc2.AK {
		t.Fatalf("hw global credential must return isolated copies from cache: %p vs %p err=%v", gc1, gc2, err)
	}
	gc1.DomainId = "mutated"
	if gc2.DomainId != "" {
		t.Fatalf("mutating one global credential copy leaked to another: %q", gc2.DomainId)
	}
	if cfg := huaweiHTTPConfig(context.Background()); cfg.AllowRedirects || cfg.RoundTripper == nil {
		t.Fatalf("huaweiHTTPConfig must disable redirects and share transport: %+v", cfg)
	}
}

func TestHuaweiDeepAndInstanceDetailRows(t *testing.T) {
	huawei := &huaweiAdapter{name: "huawei-prod"}
	clusterID, kmsID := "cluster-a", "private-key-ref"
	cce := &ccemodel.ShowClusterResponse{Metadata: &ccemodel.ClusterMetadata{Uid: &clusterID}, Spec: &ccemodel.ClusterSpec{}}
	row := huawei.huaweiCCEDetailRow(cce, "cn-north-4", "project-a")
	posture := row["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["secrets_encryption_enabled"] != true || posture["secrets_encryption_mode"] != "Default" || posture["control_plane_storage_encrypted"] != nil {
		t.Fatalf("CCE default secret encryption and unknown storage encryption were conflated: %+v", posture)
	}
	mode := ccemodel.GetEncryptionConfigModeEnum().KMS
	cce.Spec.EncryptionConfig = &ccemodel.EncryptionConfig{Mode: &mode, KmsKeyID: &kmsID}
	row = huawei.huaweiCCEDetailRow(cce, "cn-north-4", "project-a")
	posture = row["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["secrets_encryption_mode"] != "KMS" || posture["secrets_encryption_key_reference_present"] != true || strings.Contains(fmt.Sprint(row), kmsID) {
		t.Fatalf("unexpected CCE KMS encryption evidence: %+v", posture)
	}

	var huaweiDetail ecsmodel.ServerDetail
	if err := json.Unmarshal([]byte(`{"id":"server-a","name":"web-1","status":"ACTIVE","created":"2026-01-02T03:04:05Z","OS-EXT-SRV-ATTR:user_data":"top-secret-user-data","metadata":{"vpc_id":"vpc-a","os_type":"Linux","metering.image_id":"img-a","admin":"password","console":"vnc-secret","arbitrary":"must-not-leak"}}`), &huaweiDetail); err != nil {
		t.Fatal(err)
	}
	huaweiRow := huawei.huaweiServerDetailRow(huaweiDetail, "ap-southeast-3", "project-a")
	shared.AssertDetailRowSafe(t, huaweiRow, "huawei", "project_id", "project-a")
	if huaweiRow["id"] != "server-a" || huaweiRow["kind"] != "instance" || huaweiRow["state"] != "active" || huaweiRow["attributes"].(map[string]any)["vpc_id"] != "vpc-a" {
		t.Fatalf("Huawei detail row = %#v, want stable instance fields", huaweiRow)
	}
}

func BenchmarkHuaweiCredentialCached(b *testing.B) {
	b.Setenv("HUAWEICLOUD_SDK_AK", "hw-ak")
	b.Setenv("HUAWEICLOUD_SDK_SK", "hw-sk")
	hw := newHuaweiAdapter("hw", config.Profile{Provider: model.ProviderHuawei, Credential: config.Credential{Source: "env"}})
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := hw.huaweiBasicCredential("op", "proj-1"); err != nil {
			b.Fatal(err)
		}
	}
}
