package aws

import (
	"fmt"
	"testing"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestAWSDeepDetailRowsExposeUnifiedPostureAndBoundedRelatedFields(t *testing.T) {
	aws := &awsAdapter{name: "aws-prod"}
	storageEncrypted, backupRetention, multiAZ, publiclyAccessible, deletionProtection, autoMinor := true, int32(7), true, false, true, true
	rdsRow := aws.awsRDSDetailRow(rdstypes.DBInstance{
		DBInstanceIdentifier:         awsbase.String("db-1"),
		DBInstanceStatus:             awsbase.String("available"),
		StorageEncrypted:             &storageEncrypted,
		BackupRetentionPeriod:        &backupRetention,
		MultiAZ:                      &multiAZ,
		PubliclyAccessible:           &publiclyAccessible,
		DeletionProtection:           &deletionProtection,
		AutoMinorVersionUpgrade:      &autoMinor,
		EnabledCloudwatchLogsExports: []string{"error", "audit"},
	}, "us-east-1", "123456789012")
	posture := rdsRow["attributes"].(map[string]any)["posture"].(map[string]any)
	for key, want := range map[string]any{"encryption_enabled": true, "backup_enabled": true, "logging_enabled": true, "audit_enabled": true} {
		if posture[key] != want {
			t.Fatalf("AWS RDS posture[%q] = %#v, want %#v", key, posture[key], want)
		}
	}
	if _, ok := posture["raw_response"]; ok {
		t.Fatal("AWS RDS row contains raw posture response")
	}

	row := shared.NewDeepDetailRow(model.ProviderAWS, "aws-prod", "cluster-a", "cluster-a", "eks", "AWS::EKS::Cluster", "kubernetes", "cluster", "us-east-1", "123456789012")
	values := make([]string, 0, 105)
	for i := 0; i < 102; i++ {
		values = append(values, fmt.Sprintf("subnet-%03d", i))
	}
	values = append(values, "subnet-000", "")
	shared.SetRelated(row, "subnet_ids", values)
	related := row["attributes"].(map[string]any)["related"].(map[string]any)["subnet_ids"].([]string)
	if len(related) != 100 || related[0] != "subnet-000" || related[99] != "subnet-099" {
		t.Fatalf("related subnet IDs = len %d first %q last %q, want 100 unique bounded values", len(related), related[0], related[99])
	}
	shared.SetPosture(row, "deletion_protection", true)
	if row["attributes"].(map[string]any)["posture"].(map[string]any)["deletion_protection"] != true {
		t.Fatal("unified posture setter did not retain boolean posture")
	}
}
