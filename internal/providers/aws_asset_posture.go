package providers

import (
	"context"
	"strings"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/rds"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func awsAssetPostureOperations() []provider.Operation {
	volume := operation(provider.AWSVolumePostureOperation, model.ProviderAWS, "ec2", "Read one EBS volume, attachment IDs and encryption key manager", detailParameters("volume_id"))
	volume.RequestsPerRead = 3
	snapshot := operation(provider.AWSSnapshotPostureOperation, model.ProviderAWS, "ec2", "Read one owned EBS snapshot and encryption key manager", detailParameters("snapshot_id"))
	snapshot.RequestsPerRead = 3
	cluster := operation(provider.AWSRDSClusterPostureOperation, model.ProviderAWS, "rds", "Read one owned RDS database cluster, its backup policy and bound TLS configuration", detailParameters("db_cluster_identifier"))
	cluster.RequestsPerRead = 3
	cluster = operationEvidence(cluster, "rds:DescribeDBClusters rds:DescribeDBClusterParameters", "attributes.db_cluster_parameter_group attributes.db_cluster_parameter_group_members attributes.related.security_group_ids attributes.posture.backup_retention_days attributes.posture.transport_encryption_configured_required attributes.posture.transport_encryption_required attributes.evidence")
	return []provider.Operation{volume, snapshot, cluster}
}

func (a *awsAdapter) readAssetPosture(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "resource posture returns one resource"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "resource detail requires account verification and one product request"}
	}
	var id string
	for key := range op.Parameters {
		var err error
		id, err = awsDirectIdentifier(req, key)
		if err != nil || !cloudRegionPattern.MatchString(id) || (key == "volume_id" && !strings.HasPrefix(id, "vol-")) || (key == "snapshot_id" && !strings.HasPrefix(id, "snap-")) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact, typed AWS resource identifier is required"}
		}
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op.Name); err != nil {
		return page, err
	}
	page.Requests++
	var row map[string]any
	var encrypted *bool
	var key string
	client := ec2.NewFromConfig(cfg)
	switch op.Name {
	case provider.AWSVolumePostureOperation:
		out, err := client.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: []string{id}})
		if err != nil {
			return page, awsReadError(ctx, op.Name, "EBS volume", err)
		}
		for _, volume := range out.Volumes {
			if awsbase.ToString(volume.VolumeId) != id {
				continue
			}
			row = newDeepDetailRow(a.Provider(), a.name, id, id, "ec2", "AWS::EC2::Volume", "compute", "disk", region, account)
			encrypted, key = volume.Encrypted, awsbase.ToString(volume.KmsKeyId)
			instances := make([]string, 0, len(volume.Attachments))
			for _, attachment := range volume.Attachments {
				instances = append(instances, awsbase.ToString(attachment.InstanceId))
			}
			setRelated(row, "instance_ids", instances)
			setRelated(row, "snapshot_ids", []string{awsbase.ToString(volume.SnapshotId)})
			break
		}
	case provider.AWSSnapshotPostureOperation:
		out, err := client.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{SnapshotIds: []string{id}, OwnerIds: []string{"self"}})
		if err != nil {
			return page, awsReadError(ctx, op.Name, "EBS snapshot", err)
		}
		for _, snapshot := range out.Snapshots {
			if awsbase.ToString(snapshot.SnapshotId) != id || awsbase.ToString(snapshot.OwnerId) != account {
				continue
			}
			row = newDeepDetailRow(a.Provider(), a.name, id, id, "ec2", "AWS::EC2::Snapshot", "compute", "snapshot", region, account)
			encrypted, key = snapshot.Encrypted, awsbase.ToString(snapshot.KmsKeyId)
			setRelated(row, "volume_ids", []string{awsbase.ToString(snapshot.VolumeId)})
			break
		}
	case provider.AWSRDSClusterPostureOperation:
		database := rds.NewFromConfig(cfg)
		out, err := database.DescribeDBClusters(ctx, &rds.DescribeDBClustersInput{DBClusterIdentifier: &id})
		if err != nil {
			return page, awsReadError(ctx, op.Name, "RDS cluster", err)
		}
		if len(out.DBClusters) > 1 || awsbase.ToString(out.Marker) != "" {
			return page, invalidDatabaseResponse(op.Name, "RDS did not return one exact database cluster")
		}
		for _, cluster := range out.DBClusters {
			resourceID := awsbase.ToString(cluster.DBClusterArn)
			resource, err := arn.Parse(resourceID)
			if err != nil || resource.Service != "rds" || resource.AccountID != account || resource.Region != region || resource.Resource != "cluster:"+id || awsbase.ToString(cluster.DBClusterIdentifier) != id {
				continue
			}
			row = newDeepDetailRow(a.Provider(), a.name, resourceID, id, "rds", "AWS::RDS::DBCluster", "database", "database", region, account)
			setPostureBool(row, "encryption_enabled", cluster.StorageEncrypted)
			if days := cluster.BackupRetentionPeriod; days != nil && *days >= 0 {
				setPosture(row, "backup_enabled", *days != 0)
				setPosture(row, "backup_retention_days", *days)
			}
			members := make([]string, 0, len(cluster.DBClusterMembers))
			for _, member := range cluster.DBClusterMembers {
				members = append(members, awsbase.ToString(member.DBInstanceIdentifier))
			}
			setRelated(row, "db_instance_ids", members)
			groups := make([]string, 0, len(cluster.VpcSecurityGroups))
			for _, group := range cluster.VpcSecurityGroups {
				groups = append(groups, awsbase.ToString(group.VpcSecurityGroupId))
			}
			setRelated(row, "security_group_ids", groups)
			page.Rows, page.Scanned = []map[string]any{row}, 1
			a.readRDSClusterTLS(ctx, req, &page, database, row, id, cluster)
			return page, nil
		}
	}
	if row == nil {
		return page, deepNotFound(op.Name, "resource")
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	if encrypted == nil {
		return page, nil
	}
	attrs := row["attributes"].(map[string]any)
	attrs["encrypted"] = *encrypted
	if !*encrypted {
		attrs["evidence"] = map[string]any{"encryption_key_manager": "not_applicable"}
		return page, nil
	}
	parsed, err := arn.Parse(key)
	if err != nil || parsed.Service != "kms" || parsed.AccountID != account || parsed.Region != region || !strings.HasPrefix(parsed.Resource, "key/") {
		attrs["evidence"] = map[string]any{"encryption_key_manager": "not_collected"}
		return page, nil
	}
	if req.RequestBudget == 2 {
		page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, ResourceID: id, Message: "no remaining request to verify the encryption key manager"}
		return page, nil
	}
	page.Requests++
	response, err := kms.NewFromConfig(cfg).DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &key})
	if err != nil {
		var issue *provider.Error
		issue, _ = awsReadError(ctx, op.Name, "EBS encryption key", err).(*provider.Error)
		if issue == nil {
			return page, ctx.Err()
		}
		page.Incomplete = issue
		issue.ResourceID = id
		attrs["evidence"] = map[string]any{"encryption_key_manager": storageEvidenceState(issue)}
		return page, nil
	}
	if response.KeyMetadata != nil && awsbase.ToString(response.KeyMetadata.Arn) == key && (response.KeyMetadata.KeyManager == "AWS" || response.KeyMetadata.KeyManager == "CUSTOMER") {
		attrs["encryption_key_manager"] = strings.ToLower(string(response.KeyMetadata.KeyManager))
	} else {
		page.Incomplete = invalidDatabaseResponse(op.Name, "KMS did not return the bound key manager")
		page.Incomplete.ResourceID = id
	}
	return page, nil
}
