package alibaba

import (
	"testing"

	"github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
)

func TestAlibabaRDSConnectionModeSafeDoesNotClaimTLSRequired(t *testing.T) {
	a := &alibabaAdapter{name: "ali-prod"}
	row := a.alibabaRDSDetailRow(rds.DBInstanceAttribute{
		DBInstanceId:   "rm-123",
		RegionId:       "cn-hangzhou",
		Engine:         "MySQL",
		ConnectionMode: "Safe", // Database proxy mode, NOT TLS enforcement
	}, "1234567890")
	attrs := row["attributes"].(map[string]any)
	posture := attrs["posture"].(map[string]any)
	if _, exists := posture["transport_encryption_required"]; exists {
		t.Fatalf("ConnectionMode=Safe must not set posture.transport_encryption_required: %+v", posture)
	}
	if attrs["connection_mode"] != "Safe" {
		t.Fatalf("expected attributes.connection_mode=Safe, got %+v", attrs)
	}
}
