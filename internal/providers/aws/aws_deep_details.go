package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"strconv"
	"strings"
)

type awsRDSDetailAPI interface {
	DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error)
}

type awsEKSDetailAPI interface {
	DescribeCluster(context.Context, *eks.DescribeClusterInput, ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
}

var newAWSRDSDetailClient = func(cfg awsbase.Config) awsRDSDetailAPI { return rds.NewFromConfig(cfg) }

var newAWSEKSDetailClient = func(cfg awsbase.Config) awsEKSDetailAPI { return eks.NewFromConfig(cfg) }

func (a *awsAdapter) listRDSPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AWSDatabasePostureOperation
	if err := shared.DatabasePostureScope(a.profile, "rds", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !awsAccountPattern.MatchString(account) || req.Accounts[0] != account {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "database posture requires the configured AWS account ID"}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	if req.RequestBudget > 0 && req.RequestBudget < 2 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "RDS posture requires request budget for account verification and instance enumeration"}
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op)
	}
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
	if err != nil {
		return provider.Page{Requests: stsReqs}, err
	}
	limit := int32(max(20, min(req.Limit, 100)))
	output, err := newAWSRDSDetailClient(cfg).DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{MaxRecords: &limit, Marker: awsOptionalString(req.PageToken)})
	page := provider.Page{Requests: stsReqs + 1}
	if err != nil {
		return page, awsReadError(ctx, op, "RDS instance list", err)
	}
	if output == nil {
		return page, shared.InvalidDatabaseResponse(op, "AWS omitted the RDS instance list")
	}
	page.NextToken = awsbase.ToString(output.Marker)
	page.Scanned = len(output.DBInstances)
	for _, instance := range output.DBInstances {
		engine := awsbase.ToString(instance.Engine)
		if engine == "docdb" || engine == "neptune" {
			continue
		}
		id := awsbase.ToString(instance.DBInstanceIdentifier)
		if id == "" {
			return provider.Page{Requests: 2}, shared.InvalidDatabaseResponse(op, "AWS returned an RDS instance without an identifier")
		}
		if instance.DBInstanceArn != nil {
			resource, err := arn.Parse(*instance.DBInstanceArn)
			if err != nil || resource.AccountID != account || resource.Service != "rds" || resource.Region != region || resource.Resource != "db:"+id {
				return provider.Page{Requests: 2}, shared.InvalidDatabaseResponse(op, "AWS returned an RDS instance outside the configured account or region")
			}
		}
		row := a.awsRDSDetailRow(instance, region, account)
		if instance.DBInstanceArn != nil {
			row["attributes"].(map[string]any)["backup_resource_id"] = *instance.DBInstanceArn
		}
		fields := map[string]any{
			"publicly_accessible": shared.DatabaseField(instance.PubliclyAccessible),
			"encryption_enabled":  shared.DatabaseField(instance.StorageEncrypted),
		}
		// Aurora and Multi-AZ DB cluster backup policies belong to the cluster.
		if awsbase.ToString(instance.DBClusterIdentifier) == "" && !strings.HasPrefix(engine, "aurora") {
			fields["backup_enabled"], fields["backup_retention_days"] = nil, nil
			if days := instance.BackupRetentionPeriod; days != nil && *days >= 0 {
				fields["backup_enabled"], fields["backup_retention_days"] = *days > 0, *days
			}
		}
		shared.ApplyDatabasePosture(row, fields)
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (a *awsAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	if request.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: spec.Operation, Message: "detail read requires caller verification and one product request"}
	}
	cfg, err := a.sdkConfig(ctx, region, spec.Operation)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, spec.Operation)
	if err != nil {
		return provider.Page{Requests: stsReqs}, err
	}
	switch spec.Domain {
	case "database":
		identifier, err := shared.NativeIdentifier(request.Params, "db_instance_identifier")
		if err != nil {
			return provider.Page{Requests: stsReqs}, shared.DeepParameterError(spec.Operation, err)
		}
		output, err := newAWSRDSDetailClient(cfg).DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: &identifier})
		if err != nil {
			return provider.Page{Requests: stsReqs + 1}, shared.AttributeInstanceDetailError(classifyAWSError(err), spec.Operation)
		}
		for _, instance := range output.DBInstances {
			if awsbase.ToString(instance.DBInstanceIdentifier) == identifier {
				if instance.DBInstanceArn != nil {
					if arnErr := verifyAWSResourceARN(*instance.DBInstanceArn, "rds", region, account, spec.Operation, "an RDS instance"); arnErr != nil {
						return provider.Page{Requests: stsReqs + 1}, arnErr
					}
				}
				page := shared.OneDeepDetailPage(a.awsRDSDetailRow(instance, region, account))
				page.Requests += stsReqs
				return page, nil
			}
		}
	case "kubernetes":
		name, err := shared.NativeIdentifier(request.Params, "name")
		if err != nil {
			return provider.Page{Requests: stsReqs}, shared.DeepParameterError(spec.Operation, err)
		}
		output, err := newAWSEKSDetailClient(cfg).DescribeCluster(ctx, &eks.DescribeClusterInput{Name: &name})
		if err != nil {
			return provider.Page{Requests: stsReqs + 1}, shared.AttributeInstanceDetailError(classifyAWSError(err), spec.Operation)
		}
		if output.Cluster != nil && awsbase.ToString(output.Cluster.Name) == name {
			if output.Cluster.Arn != nil {
				if arnErr := verifyAWSResourceARN(*output.Cluster.Arn, "eks", region, account, spec.Operation, "an EKS cluster"); arnErr != nil {
					return provider.Page{Requests: stsReqs + 1}, arnErr
				}
			}
			page := shared.OneDeepDetailPage(a.awsEKSDetailRow(*output.Cluster, region, account))
			page.Requests += stsReqs
			return page, nil
		}
	}
	return provider.Page{Requests: stsReqs + 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
}

func (a *awsAdapter) awsRDSDetailRow(instance rdstypes.DBInstance, region, account string) map[string]any {
	id := awsbase.ToString(instance.DBInstanceIdentifier)
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "rds", "AWS::RDS::DBInstance", "database", "database", region, account)
	row["state"] = strings.ToLower(awsbase.ToString(instance.DBInstanceStatus))
	row["zone"] = awsbase.ToString(instance.AvailabilityZone)
	if instance.InstanceCreateTime != nil {
		row["created_at"] = instance.InstanceCreateTime.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
	}
	attributes := row["attributes"].(map[string]any)
	attributes["engine"] = awsbase.ToString(instance.Engine)
	attributes["engine_version"] = awsbase.ToString(instance.EngineVersion)
	attributes["instance_type"] = awsbase.ToString(instance.DBInstanceClass)
	attributes["storage_gb"] = awsbase.ToInt32(instance.AllocatedStorage)
	attributes["billing_mode"] = awsbase.ToString(instance.LicenseModel)
	if instance.DBSubnetGroup != nil {
		attributes["vpc_id"] = awsbase.ToString(instance.DBSubnetGroup.VpcId)
		subnets := make([]string, 0, len(instance.DBSubnetGroup.Subnets))
		for _, subnet := range instance.DBSubnetGroup.Subnets {
			subnets = append(subnets, awsbase.ToString(subnet.SubnetIdentifier))
		}
		shared.SetRelated(row, "subnet_ids", subnets)
	}
	securityGroups := make([]string, 0, len(instance.VpcSecurityGroups))
	for _, group := range instance.VpcSecurityGroups {
		securityGroups = append(securityGroups, awsbase.ToString(group.VpcSecurityGroupId))
	}
	shared.SetRelated(row, "security_group_ids", securityGroups)
	if instance.DBParameterGroups != nil {
		groups := make([]map[string]string, 0, len(instance.DBParameterGroups))
		for _, group := range instance.DBParameterGroups {
			name := awsbase.ToString(group.DBParameterGroupName)
			if name != "" {
				groups = append(groups, map[string]string{"name": name, "apply_status": awsbase.ToString(group.ParameterApplyStatus)})
			}
		}
		attributes["db_parameter_groups"] = groups
	}
	if cluster := awsbase.ToString(instance.DBClusterIdentifier); cluster != "" {
		attributes["db_cluster_id"] = cluster
	}
	shared.SetPosture(row, "encryption_enabled", awsbase.ToBool(instance.StorageEncrypted))
	shared.SetPosture(row, "backup_enabled", awsbase.ToInt32(instance.BackupRetentionPeriod) > 0)
	shared.SetPosture(row, "backup_retention_days", awsbase.ToInt32(instance.BackupRetentionPeriod))
	shared.SetPosture(row, "multi_zone", awsbase.ToBool(instance.MultiAZ))
	shared.SetPosture(row, "publicly_accessible", awsbase.ToBool(instance.PubliclyAccessible))
	shared.SetPosture(row, "deletion_protection", awsbase.ToBool(instance.DeletionProtection))
	shared.SetPosture(row, "automatic_minor_version_upgrade", awsbase.ToBool(instance.AutoMinorVersionUpgrade))
	if instance.EnabledCloudwatchLogsExports != nil {
		auditEnabled := false
		for _, logType := range instance.EnabledCloudwatchLogsExports {
			if strings.Contains(strings.ToLower(logType), "audit") {
				auditEnabled = true
			}
		}
		shared.SetPosture(row, "logging_enabled", len(instance.EnabledCloudwatchLogsExports) > 0)
		shared.SetPosture(row, "audit_enabled", auditEnabled)
	}
	row["native"].(map[string]any)["instance_type"] = awsbase.ToString(instance.DBInstanceClass)
	return row
}

func (a *awsAdapter) awsEKSDetailRow(cluster ekstypes.Cluster, region, account string) map[string]any {
	id := awsbase.ToString(cluster.Arn)
	if id == "" {
		id = awsbase.ToString(cluster.Name)
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, awsbase.ToString(cluster.Name), "eks", "AWS::EKS::Cluster", "kubernetes", "cluster", region, account)
	row["state"] = strings.ToLower(string(cluster.Status))
	if cluster.CreatedAt != nil {
		row["created_at"] = cluster.CreatedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00")
	}
	attributes := row["attributes"].(map[string]any)
	attributes["version"] = awsbase.ToString(cluster.Version)
	attributes["platform_version"] = awsbase.ToString(cluster.PlatformVersion)
	if cluster.KubernetesNetworkConfig != nil {
		attributes["network_plugin"] = "aws-vpc-cni"
		attributes["service_cidr"] = awsbase.ToString(cluster.KubernetesNetworkConfig.ServiceIpv4Cidr)
		if attributes["service_cidr"] == "" {
			attributes["service_cidr"] = awsbase.ToString(cluster.KubernetesNetworkConfig.ServiceIpv6Cidr)
		}
	}
	if cluster.ResourcesVpcConfig != nil {
		attributes["vpc_id"] = awsbase.ToString(cluster.ResourcesVpcConfig.VpcId)
		shared.SetRelated(row, "subnet_ids", cluster.ResourcesVpcConfig.SubnetIds)
		groups := append([]string(nil), cluster.ResourcesVpcConfig.SecurityGroupIds...)
		groups = append(groups, awsbase.ToString(cluster.ResourcesVpcConfig.ClusterSecurityGroupId))
		shared.SetRelated(row, "security_group_ids", groups)
		shared.SetPosture(row, "public_endpoint_enabled", cluster.ResourcesVpcConfig.EndpointPublicAccess)
		shared.SetPosture(row, "private_endpoint_enabled", cluster.ResourcesVpcConfig.EndpointPrivateAccess)
		if cluster.ResourcesVpcConfig.PublicAccessCidrs != nil {
			shared.SetPosture(row, "authorized_source_cidrs", cluster.ResourcesVpcConfig.PublicAccessCidrs)
		}
	}
	logging := false
	audit := false
	if cluster.Logging != nil && cluster.Logging.ClusterLogging != nil {
		components := []string{}
		for _, setup := range cluster.Logging.ClusterLogging {
			if awsbase.ToBool(setup.Enabled) {
				logging = true
				for _, kind := range setup.Types {
					components = append(components, string(kind))
					if string(kind) == "audit" {
						audit = true
					}
				}
			}
		}
		shared.SetPosture(row, "control_plane_logging_enabled", logging)
		shared.SetPosture(row, "control_plane_log_components", components)
		shared.SetPosture(row, "audit_enabled", audit)
	}
	version := awsbase.ToString(cluster.Version)
	major, minor, _ := strings.Cut(version, ".")
	minorVersion, err := strconv.Atoi(minor)
	defaultEnvelope := major == "1" && err == nil && minorVersion >= 28
	if defaultEnvelope {
		shared.SetPosture(row, "control_plane_api_envelope_encryption_enabled", true)
	}
	if defaultEnvelope || cluster.EncryptionConfig != nil {
		customerKey := false
		for _, config := range cluster.EncryptionConfig {
			if config.Provider == nil || (!defaultEnvelope && !shared.StringIn(config.Resources, "secrets")) {
				continue
			}
			key, err := arn.Parse(awsbase.ToString(config.Provider.KeyArn))
			customerKey = customerKey || err == nil && key.Service == "kms" && strings.HasPrefix(key.Resource, "key/")
		}
		if customerKey || len(cluster.EncryptionConfig) == 0 {
			shared.SetPosture(row, "customer_managed_secrets_encryption", customerKey)
		}
		switch {
		case customerKey:
			shared.SetPosture(row, "secrets_encryption_key_manager", "customer")
		case defaultEnvelope && len(cluster.EncryptionConfig) == 0:
			shared.SetPosture(row, "secrets_encryption_key_manager", "platform")
		}
	}
	if defaultEnvelope || len(cluster.EncryptionConfig) != 0 {
		shared.SetPosture(row, "secrets_encryption_enabled", true)
	} else if major == "1" && err == nil {
		shared.SetPosture(row, "secrets_encryption_enabled", false)
	}
	shared.SetPosture(row, "deletion_protection", awsbase.ToBool(cluster.DeletionProtection))
	return row
}
