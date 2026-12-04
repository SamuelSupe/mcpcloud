package providers

import (
	"context"
	"strconv"
	"strings"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"

	"mcpcloud/internal/provider"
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
	if err := databasePostureScope(a.profile, "rds", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !awsAccountPattern.MatchString(account) || req.Accounts[0] != account {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "database posture requires the configured AWS account ID"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	if req.RequestBudget > 0 && req.RequestBudget < 2 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op, Message: "RDS posture requires request budget for account verification and instance enumeration"}
	}
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op)
	}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op); err != nil {
		return provider.Page{Requests: 1}, err
	}
	limit := int32(max(20, min(req.Limit, 100)))
	output, err := newAWSRDSDetailClient(cfg).DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{MaxRecords: &limit, Marker: awsOptionalString(req.PageToken)})
	page := provider.Page{Requests: 2}
	if err != nil {
		return page, awsReadError(ctx, op, "RDS instance list", err)
	}
	if output == nil {
		return page, invalidDatabaseResponse(op, "AWS omitted the RDS instance list")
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
			return provider.Page{Requests: 2}, invalidDatabaseResponse(op, "AWS returned an RDS instance without an identifier")
		}
		if instance.DBInstanceArn != nil {
			resource, err := arn.Parse(*instance.DBInstanceArn)
			if err != nil || resource.AccountID != account || resource.Service != "rds" || resource.Region != region || resource.Resource != "db:"+id {
				return provider.Page{Requests: 2}, invalidDatabaseResponse(op, "AWS returned an RDS instance outside the configured account or region")
			}
		}
		row := a.awsRDSDetailRow(instance, region, account)
		if instance.DBInstanceArn != nil {
			row["attributes"].(map[string]any)["backup_resource_id"] = *instance.DBInstanceArn
		}
		fields := map[string]any{
			"publicly_accessible": databaseField(instance.PubliclyAccessible),
			"encryption_enabled":  databaseField(instance.StorageEncrypted),
		}
		// Aurora and Multi-AZ DB cluster backup policies belong to the cluster.
		if awsbase.ToString(instance.DBClusterIdentifier) == "" && !strings.HasPrefix(engine, "aurora") {
			fields["backup_enabled"], fields["backup_retention_days"] = nil, nil
			if days := instance.BackupRetentionPeriod; days != nil && *days >= 0 {
				fields["backup_enabled"], fields["backup_retention_days"] = *days > 0, *days
			}
		}
		applyDatabasePosture(row, fields)
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (a *awsAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if err := validateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(request.Region, a.profile.Regions, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, spec.operation)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, spec.operation)
	}
	switch spec.domain {
	case "database":
		identifier, err := nativeIdentifier(request.Params, "db_instance_identifier")
		if err != nil {
			return provider.Page{}, deepParameterError(spec.operation, err)
		}
		output, err := newAWSRDSDetailClient(cfg).DescribeDBInstances(ctx, &rds.DescribeDBInstancesInput{DBInstanceIdentifier: &identifier})
		if err != nil {
			return provider.Page{}, attributeInstanceDetailError(classifyAWSError(err), spec.operation)
		}
		for _, instance := range output.DBInstances {
			if awsbase.ToString(instance.DBInstanceIdentifier) == identifier {
				return oneDeepDetailPage(a.awsRDSDetailRow(instance, region, account)), nil
			}
		}
	case "kubernetes":
		name, err := nativeIdentifier(request.Params, "name")
		if err != nil {
			return provider.Page{}, deepParameterError(spec.operation, err)
		}
		output, err := newAWSEKSDetailClient(cfg).DescribeCluster(ctx, &eks.DescribeClusterInput{Name: &name})
		if err != nil {
			return provider.Page{}, attributeInstanceDetailError(classifyAWSError(err), spec.operation)
		}
		if output.Cluster != nil && awsbase.ToString(output.Cluster.Name) == name {
			return oneDeepDetailPage(a.awsEKSDetailRow(*output.Cluster, region, account)), nil
		}
	}
	return provider.Page{Requests: 1}, deepNotFound(spec.operation, spec.kind)
}

func (a *awsAdapter) awsRDSDetailRow(instance rdstypes.DBInstance, region, account string) map[string]any {
	id := awsbase.ToString(instance.DBInstanceIdentifier)
	row := newDeepDetailRow(a.Provider(), a.name, id, id, "rds", "AWS::RDS::DBInstance", "database", "database", region, account)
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
		setRelated(row, "subnet_ids", subnets)
	}
	securityGroups := make([]string, 0, len(instance.VpcSecurityGroups))
	for _, group := range instance.VpcSecurityGroups {
		securityGroups = append(securityGroups, awsbase.ToString(group.VpcSecurityGroupId))
	}
	setRelated(row, "security_group_ids", securityGroups)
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
	setPosture(row, "encryption_enabled", awsbase.ToBool(instance.StorageEncrypted))
	setPosture(row, "backup_enabled", awsbase.ToInt32(instance.BackupRetentionPeriod) > 0)
	setPosture(row, "backup_retention_days", awsbase.ToInt32(instance.BackupRetentionPeriod))
	setPosture(row, "multi_zone", awsbase.ToBool(instance.MultiAZ))
	setPosture(row, "publicly_accessible", awsbase.ToBool(instance.PubliclyAccessible))
	setPosture(row, "deletion_protection", awsbase.ToBool(instance.DeletionProtection))
	setPosture(row, "automatic_minor_version_upgrade", awsbase.ToBool(instance.AutoMinorVersionUpgrade))
	if instance.EnabledCloudwatchLogsExports != nil {
		auditEnabled := false
		for _, logType := range instance.EnabledCloudwatchLogsExports {
			if strings.Contains(strings.ToLower(logType), "audit") {
				auditEnabled = true
			}
		}
		setPosture(row, "logging_enabled", len(instance.EnabledCloudwatchLogsExports) > 0)
		setPosture(row, "audit_enabled", auditEnabled)
	}
	row["native"].(map[string]any)["instance_type"] = awsbase.ToString(instance.DBInstanceClass)
	return row
}

func (a *awsAdapter) awsEKSDetailRow(cluster ekstypes.Cluster, region, account string) map[string]any {
	id := awsbase.ToString(cluster.Arn)
	if id == "" {
		id = awsbase.ToString(cluster.Name)
	}
	row := newDeepDetailRow(a.Provider(), a.name, id, awsbase.ToString(cluster.Name), "eks", "AWS::EKS::Cluster", "kubernetes", "cluster", region, account)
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
		setRelated(row, "subnet_ids", cluster.ResourcesVpcConfig.SubnetIds)
		groups := append([]string(nil), cluster.ResourcesVpcConfig.SecurityGroupIds...)
		groups = append(groups, awsbase.ToString(cluster.ResourcesVpcConfig.ClusterSecurityGroupId))
		setRelated(row, "security_group_ids", groups)
		setPosture(row, "public_endpoint_enabled", cluster.ResourcesVpcConfig.EndpointPublicAccess)
		setPosture(row, "private_endpoint_enabled", cluster.ResourcesVpcConfig.EndpointPrivateAccess)
		if cluster.ResourcesVpcConfig.PublicAccessCidrs != nil {
			setPosture(row, "authorized_source_cidrs", cluster.ResourcesVpcConfig.PublicAccessCidrs)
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
		setPosture(row, "control_plane_logging_enabled", logging)
		setPosture(row, "control_plane_log_components", components)
		setPosture(row, "audit_enabled", audit)
	}
	version := awsbase.ToString(cluster.Version)
	major, minor, _ := strings.Cut(version, ".")
	minorVersion, err := strconv.Atoi(minor)
	defaultEnvelope := major == "1" && err == nil && minorVersion >= 28
	if defaultEnvelope {
		setPosture(row, "control_plane_api_envelope_encryption_enabled", true)
	}
	if defaultEnvelope || cluster.EncryptionConfig != nil {
		customerKey := false
		for _, config := range cluster.EncryptionConfig {
			if config.Provider == nil || (!defaultEnvelope && !stringIn(config.Resources, "secrets")) {
				continue
			}
			key, err := arn.Parse(awsbase.ToString(config.Provider.KeyArn))
			customerKey = customerKey || err == nil && key.Service == "kms" && strings.HasPrefix(key.Resource, "key/")
		}
		if customerKey || len(cluster.EncryptionConfig) == 0 {
			setPosture(row, "customer_managed_secrets_encryption", customerKey)
		}
		switch {
		case customerKey:
			setPosture(row, "secrets_encryption_key_manager", "customer")
		case defaultEnvelope && len(cluster.EncryptionConfig) == 0:
			setPosture(row, "secrets_encryption_key_manager", "platform")
		}
	}
	if defaultEnvelope || len(cluster.EncryptionConfig) != 0 {
		setPosture(row, "secrets_encryption_enabled", true)
	} else if major == "1" && err == nil {
		setPosture(row, "secrets_encryption_enabled", false)
	}
	setPosture(row, "deletion_protection", awsbase.ToBool(cluster.DeletionProtection))
	return row
}

func oneDeepDetailPage(row map[string]any) provider.Page {
	return provider.Page{Rows: []map[string]any{row}, Scanned: 1, Requests: 1}
}

func deepParameterError(operation string, err error) error {
	return &provider.Error{Code: "invalid_parameter", Operation: operation, Message: err.Error()}
}

func deepNotFound(operation, kind string) error {
	return &provider.Error{Code: "not_found", Operation: operation, Message: kind + " was not returned"}
}
