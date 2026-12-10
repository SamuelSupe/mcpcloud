package provider

import (
	"fmt"
	"strings"

	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const (
	AWSInterfaceRoutingOperation         = "aws.ec2.get_interface_routing_evidence"
	AWSSubnetACLOperation                = "aws.ec2.get_subnet_network_acl_evidence"
	AWSRDSInstanceTLSOperation           = "aws.rds.get_instance_tls_evidence"
	AWSCloudTrailEvidenceOperation       = "aws.cloudtrail.get_trail_evidence"
	AWSRoleTrustOperation                = "aws.iam.get_role_trust"
	AzureRoleDefinitionEvidenceOperation = "azure.authorization.get_role_definition"
	AzureRoleAssignmentEvidenceOperation = "azure.authorization.get_role_assignment"
)

const (
	AlibabaACKControlPlaneOperation   = "alibaba.cs.get_control_plane_posture"
	HuaweiCCEClusterOperation         = "huawei.cce.show_cluster"
	TencentTKEEndpointStatusOperation = "tencent.tke.describe_cluster_endpoint_status"
)

const (
	AlibabaDatabaseSecurityOperation    = "alibaba.rds.get_security_configuration"
	TencentDatabaseSecurityOperation    = "tencent.cdb.get_security_configuration"
	VolcengineDatabaseSecurityOperation = "volcengine.rdsmysql.get_security_configuration"
)

const (
	AzureDiskPostureOperation          = "azure.compute.disks.get"
	AzureSnapshotPostureOperation      = "azure.compute.snapshots.get"
	GCPDiskPostureOperation            = "gcp.compute.disks.get"
	GCPSnapshotPostureOperation        = "gcp.compute.snapshots.get"
	AWSVolumePostureOperation          = "aws.ec2.describe_volume"
	AWSSnapshotPostureOperation        = "aws.ec2.describe_snapshot"
	AWSRDSClusterPostureOperation      = "aws.rds.describe_db_cluster"
	AlibabaDiskPostureOperation        = "alibaba.ecs.describe_disk"
	AlibabaSnapshotPostureOperation    = "alibaba.ecs.describe_snapshot"
	HuaweiDiskPostureOperation         = "huawei.evs.show_volume"
	HuaweiSnapshotPostureOperation     = "huawei.evs.show_snapshot"
	TencentDiskPostureOperation        = "tencent.cbs.describe_disk"
	TencentSnapshotPostureOperation    = "tencent.cbs.describe_snapshot"
	VolcengineDiskPostureOperation     = "volcengine.ebs.describe_volume"
	VolcengineSnapshotPostureOperation = "volcengine.ebs.describe_snapshot"
)

type ResourcePostureSpec struct {
	Kind        string       `json:"kind"`
	Operation   string       `json:"native_operation"`
	Permissions []string     `json:"permissions,omitempty"`
	Source      model.Source `json:"source"`
	Fields      []string     `json:"fields"`
	types       []string
}

func ResourcePostureCoverage(cloud model.Provider) []ResourcePostureSpec {
	var compute, cluster, regionalDatabase, regionalDisk, regionalSnapshot ResourcePostureSpec
	switch cloud {
	case model.ProviderAWS:
		compute = postureSpec("aws.ec2.describe_instance", "ec2:instance aws::ec2::instance", "ec2:DescribeInstances", "vpc_id subnet_id private_ip_addresses public_ip_addresses related.network_interface_ids related.security_group_ids related.volume_ids")
		cluster = postureSpec("aws.eks.describe_cluster", "eks:cluster aws::eks::cluster", "eks:DescribeCluster", "vpc_id related.subnet_ids related.security_group_ids posture.public_endpoint_enabled posture.private_endpoint_enabled posture.authorized_source_cidrs posture.control_plane_logging_enabled posture.control_plane_log_components posture.audit_enabled posture.customer_managed_secrets_encryption posture.secrets_encryption_enabled posture.secrets_encryption_key_manager posture.control_plane_api_envelope_encryption_enabled")
	case model.ProviderGCP:
		compute = postureSpec("gcp.compute.instances.get", "compute.googleapis.com/instance", "compute.instances.get", "vpc_id subnet_id private_ip_addresses public_ip_addresses related.network_ids related.subnet_ids")
		cluster = postureSpec("gcp.container.clusters.get", "container.googleapis.com/cluster", "container.clusters.get", "vpc_id related.subnet_ids posture.public_endpoint_enabled posture.private_endpoint_enabled posture.dns_external_traffic_allowed posture.authorized_source_cidrs posture.authorized_networks_enabled posture.admin_activity_audit_enabled posture.control_plane_logging_enabled posture.control_plane_log_components posture.secrets_encryption_enabled posture.control_plane_storage_encrypted posture.control_plane_storage_key_manager posture.configured_secrets_encryption_key_manager")
	case model.ProviderAzure:
		compute = postureSpec("azure.compute.virtual_machines.get", "microsoft.compute/virtualmachines", "Microsoft.Compute/virtualMachines/read", "related.network_interface_ids related.volume_ids")
		cluster = postureSpec("azure.containerservice.managed_clusters.get", "microsoft.containerservice/managedclusters", "Microsoft.ContainerService/managedClusters/read Microsoft.Insights/diagnosticSettings/read", "posture.audit_enabled posture.public_endpoint_enabled posture.private_endpoint_enabled posture.private_cluster_public_fqdn_enabled posture.authorized_source_cidrs posture.local_accounts_disabled posture.rbac_enabled posture.secrets_kms_encryption_enabled posture.customer_managed_secrets_encryption")
	case model.ProviderAlibaba:
		regionalDisk = postureSpec(AlibabaDiskPostureOperation, "acs::ecs::disk", "ecs:DescribeDisks kms:DescribeKey kms:ListAliasesByKeyId", "encrypted encryption_key_manager encryption_key_reference_present related.instance_ids related.snapshot_ids")
		regionalSnapshot = postureSpec(AlibabaSnapshotPostureOperation, "acs::ecs::snapshot", "ecs:DescribeSnapshots kms:DescribeKey kms:ListAliasesByKeyId", "encrypted encryption_key_manager encryption_key_reference_present related.volume_ids related.snapshot_ids")
		regionalDatabase = postureSpec(AlibabaDatabaseSecurityOperation, "acs::rds::dbinstance", "rds:DescribeDBInstanceAttribute rds:DescribeDBInstanceIPArrayList rds:DescribeDBInstanceSSL rds:DescribePGHbaConfig rds:DescribeDBInstanceTDE rds:DescribeBackupPolicy", "posture.allowed_ip_groups posture.transport_encryption_enabled posture.transport_encryption_required posture.postgresql_hba_rule_counts posture.transparent_data_encryption_enabled posture.backup_retention_days")
		compute = postureSpec("alibaba.ecs.describe_instance_attribute", "acs::ecs::instance", "ecs:DescribeInstanceAttribute", "vpc_id subnet_id private_ip_addresses public_ip_addresses related.security_group_ids")
		cluster = postureSpec(AlibabaACKControlPlaneOperation, "acs::ack::cluster", "sts:GetCallerIdentity cs:DescribeClusterDetail cs:GetClusterAuditProject cs:DescribeClusterResources kms:DescribeKey kms:ListAliasesByKeyId nlb:GetLoadBalancerAttribute nlb:ListListeners ecs:DescribeSecurityGroupAttribute slb:DescribeLoadBalancerAttribute slb:DescribeLoadBalancerTCPListenerAttribute slb:DescribeAccessControlListAttribute", "vpc_id related.subnet_ids related.security_group_ids related.ingress_load_balancer_ids related.control_plane_public_load_balancer_ids related.control_plane_private_load_balancer_ids related.control_plane_dns_vpc_ids posture.private_dns_zone_enabled posture.control_plane_internal_dns_enabled posture.public_endpoint_enabled posture.private_endpoint_enabled posture.audit_enabled posture.audit_sls_project posture.secrets_kms_encryption_enabled posture.secrets_encryption_key_manager posture.control_plane_endpoint_access posture.observed_control_plane_endpoint_access")
	case model.ProviderHuawei:
		regionalDisk = postureSpec(HuaweiDiskPostureOperation, "evs.volumes evs.volume os::cinder::volume", "evs:volumes:get kms:cmk:get", "encrypted encryption_key_manager encryption_key_reference_present related.instance_ids related.snapshot_ids")
		regionalSnapshot = postureSpec(HuaweiSnapshotPostureOperation, "evs.snapshots evs.snapshot os::cinder::snapshot", "evs:snapshots:get kms:cmk:get", "encrypted encryption_key_manager encryption_key_reference_present encryption_algorithm snapshot_category related.volume_ids")
		compute = postureSpec("huawei.ecs.show_server", "ecs.cloudservers ecs.cloudserver ecs.server os::nova::server", "ecs:cloudServers:get", "vpc_id private_ip_addresses public_ip_addresses related.security_group_ids related.volume_ids")
		cluster = postureSpec(HuaweiCCEClusterOperation, "cce.cluster cce.clusters os::cce::cluster", "cce:cluster:get vpc:securityGroups:get kms:cmk:get", "vpc_id related.subnet_ids related.security_group_ids related.control_plane_security_group_ids posture.public_endpoint_enabled posture.private_endpoint_enabled posture.secrets_encryption_enabled posture.secrets_encryption_mode posture.secrets_encryption_key_manager posture.configured_public_source_cidrs posture.control_plane_source_rules posture.secrets_encryption_key_reference_present posture.control_plane_storage_encrypted posture.audit_enabled posture.audit_log_retention_days")
	case model.ProviderTencent:
		regionalDisk = postureSpec(TencentDiskPostureOperation, "qcs::cbs::disk", "cbs:DescribeDisks kms:DescribeKey", "encrypted encryption_generation encryption_key_manager encryption_key_reference_present related.instance_ids")
		regionalSnapshot = postureSpec(TencentSnapshotPostureOperation, "qcs::cbs::snapshot", "cbs:DescribeSnapshots kms:DescribeKey", "encrypted encryption_key_manager encryption_key_reference_present related.volume_ids")
		regionalDatabase = postureSpec(TencentDatabaseSecurityOperation, "qcs::cdb::instance", "cdb:DescribeDBSecurityGroups cdb:DescribeSSLStatus cdb:DescribeBackupConfig", "posture.database_security_groups posture.transport_encryption_enabled posture.backup_retention_days")
		compute = postureSpec("tencent.cvm.describe_instances", "qcs::cvm::instance", "cvm:DescribeInstances", "vpc_id subnet_id private_ip_addresses public_ip_addresses related.security_group_ids")
		cluster = postureSpec(TencentTKEEndpointStatusOperation, "qcs::tke::cluster", "sts:GetCallerIdentity tke:DescribeClusterEndpointStatus tke:DescribeClusterEndpoints tke:DescribeLogSwitches tke:DescribeEncryptionStatus tke:DescribeAddon tke:DescribeAddonValues kms:DescribeKey", "posture.public_endpoint_status posture.private_endpoint_status posture.public_endpoint_enabled posture.private_endpoint_enabled posture.authorized_source_cidrs posture.audit_enabled posture.audit_configuration_status posture.audit_log_topic_region posture.secrets_encryption_key_manager posture.secrets_kms_encryption_enabled posture.secrets_kms_encryption_status related.security_group_ids related.subnet_ids related.audit_logset_ids related.audit_log_topic_ids")
	case model.ProviderVolcengine:
		regionalDisk = postureSpec(VolcengineDiskPostureOperation, "volcengine::storageebs::volume", "storage_ebs:DescribeVolumes cloudcontrol:GetResource cloudcontrol:DescribeResourceType kms:DescribeKey kms:QueryKeyring", "encrypted encryption_key_manager encryption_key_reference_present encryption_schema encryption_keyring_type related.instance_ids related.snapshot_ids")
		regionalSnapshot = postureSpec(VolcengineSnapshotPostureOperation, "volcengine::storageebs::snapshot", "storage_ebs:DescribeSnapshots cloudcontrol:GetResource cloudcontrol:DescribeResourceType kms:DescribeKey kms:QueryKeyring", "encrypted encryption_key_manager encryption_key_reference_present encryption_schema encryption_keyring_type related.volume_ids")
		regionalDatabase = postureSpec(VolcengineDatabaseSecurityOperation, "volcengine::rdsmysql::instance", "rdsmysql:DescribeDBInstanceTDE rdsmysql:DescribeBackupPolicy", "posture.transparent_data_encryption_enabled posture.backup_retention_days")
		compute = postureSpec("volcengine.ecs.describe_instances", "volcengine::ecs::instance", "ecs:DescribeInstances", "vpc_id subnet_id private_ip_addresses public_ip_addresses related.security_group_ids")
		cluster = postureSpec("volcengine.vke.list_clusters", "volcengine::vke::cluster volcengine::kubernetes::cluster", "vke:ListClusters", "vpc_id related.subnet_ids related.security_group_ids related.log_project_ids related.audit_log_topic_ids posture.public_endpoint_enabled posture.private_endpoint_enabled posture.authorized_source_cidrs posture.control_plane_logging_enabled posture.audit_enabled posture.secrets_encryption_key_manager")
	default:
		return nil
	}
	compute.Kind, cluster.Kind = "instance", "cluster"
	if cloud == model.ProviderAWS {
		volume := postureSpec(AWSVolumePostureOperation, "ec2:volume aws::ec2::volume", "ec2:DescribeVolumes kms:DescribeKey", "encrypted encryption_key_manager related.instance_ids related.snapshot_ids")
		snapshot := postureSpec(AWSSnapshotPostureOperation, "ec2:snapshot aws::ec2::snapshot", "ec2:DescribeSnapshots kms:DescribeKey", "encrypted encryption_key_manager related.volume_ids")
		database := postureSpec(AWSRDSClusterPostureOperation, "rds:cluster aws::rds::dbcluster", "rds:DescribeDBClusters rds:DescribeDBClusterParameters", "posture.encryption_enabled posture.backup_enabled posture.backup_retention_days related.db_instance_ids related.security_group_ids db_cluster_parameter_group db_cluster_parameter_group_members posture.transport_encryption_configured_required posture.transport_encryption_required")
		volume.Kind, snapshot.Kind, database.Kind = "disk", "snapshot", "database"
		routing := postureSpec(AWSInterfaceRoutingOperation, "ec2:network-interface aws::ec2::networkinterface", "ec2:DescribeNetworkInterfaces ec2:DescribeRouteTables", "vpc_id subnet_id related.instance_ids related.security_group_ids related.route_table_ids related.internet_gateway_ids posture.ipv4_has_public_address posture.ipv4_default_route_via_internet_gateway posture.route_table_association")
		routing.Kind = "network_interface"
		acl := postureSpec(AWSSubnetACLOperation, "ec2:subnet aws::ec2::subnet", "ec2:DescribeNetworkAcls", "vpc_id subnet_id related.network_acl_ids posture.network_acl_rules")
		acl.Kind = "subnet"
		instanceTLS := postureSpec(AWSRDSInstanceTLSOperation, "rds:db aws::rds::dbinstance", "rds:DescribeDBInstances rds:DescribeDBParameters", "db_parameter_groups posture.transport_encryption_configured_required posture.transport_encryption_required related.security_group_ids")
		instanceTLS.Kind = "database"
		audit := postureSpec(AWSCloudTrailEvidenceOperation, "cloudtrail:trail aws::cloudtrail::trail", "cloudtrail:GetTrail cloudtrail:GetTrailStatus cloudtrail:GetEventSelectors", "posture.logging_enabled posture.multi_region posture.organization_trail posture.delivery_targets posture.delivery_errors posture.last_delivery_at posture.event_selectors posture.advanced_event_selectors")
		role := postureSpec(AWSRoleTrustOperation, "iam:role aws::iam::role", "iam:GetRole", "trust_statements")
		audit.Kind, role.Kind, role.Source = "log_group", "role", model.SourceIAM
		return []ResourcePostureSpec{compute, cluster, volume, snapshot, database, instanceTLS, audit, role, routing, acl}
	}
	if cloud == model.ProviderAzure {
		disk := postureSpec(AzureDiskPostureOperation, "microsoft.compute/disks", "Microsoft.Compute/disks/read", "encrypted encryption_key_manager related.instance_ids related.source_resource_ids")
		snapshot := postureSpec(AzureSnapshotPostureOperation, "microsoft.compute/snapshots", "Microsoft.Compute/snapshots/read", "encrypted encryption_key_manager related.source_resource_ids")
		disk.Kind, snapshot.Kind = "disk", "snapshot"
		role := postureSpec(AzureRoleDefinitionEvidenceOperation, "microsoft.authorization/roledefinitions", "Microsoft.Authorization/roleDefinitions/read", "permissions assignable_scopes")
		binding := postureSpec(AzureRoleAssignmentEvidenceOperation, "microsoft.authorization/roleassignments", "Microsoft.Authorization/roleAssignments/read", "posture.assignment_scope posture.role_definition_id posture.assignment_condition")
		role.Kind, binding.Kind = "role", "binding"
		role.Source, binding.Source = model.SourceIAM, model.SourceIAM
		return []ResourcePostureSpec{compute, cluster, disk, snapshot, role, binding}
	}
	if cloud == model.ProviderGCP {
		disk := postureSpec(GCPDiskPostureOperation, "compute.googleapis.com/disk", "compute.disks.get", "encrypted encryption_key_manager related.instance_ids related.snapshot_ids")
		snapshot := postureSpec(GCPSnapshotPostureOperation, "compute.googleapis.com/snapshot", "compute.snapshots.get", "encrypted encryption_key_manager related.volume_ids")
		disk.Kind, snapshot.Kind = "disk", "snapshot"
		return []ResourcePostureSpec{compute, cluster, disk, snapshot}
	}
	regionalDisk.Kind, regionalSnapshot.Kind = "disk", "snapshot"
	result := []ResourcePostureSpec{compute, cluster, regionalDisk, regionalSnapshot}
	if regionalDatabase.Operation != "" {
		regionalDatabase.Kind = "database"
		result = append(result, regionalDatabase)
	}
	return result
}

func postureSpec(operation, types, permissions, fields string) ResourcePostureSpec {
	return ResourcePostureSpec{Operation: operation, Source: model.SourceResources, types: strings.Fields(types), Permissions: strings.Fields(permissions), Fields: strings.Fields(fields)}
}

// PostureBudgetHints returns (minRequests, attemptBudget) for collecting resource posture
// via the given operation within the remaining request budget.
func PostureBudgetHints(op Operation, budget int) (minRequests, attemptBudget int) {
	minRequests = max(1, op.RequestsPerRead)
	attemptBudget = max(3, minRequests)
	switch op.Name {
	case AWSVolumePostureOperation, AWSSnapshotPostureOperation, AWSRDSClusterPostureOperation,
		AlibabaDiskPostureOperation, AlibabaSnapshotPostureOperation, TencentDiskPostureOperation, TencentSnapshotPostureOperation:
		minRequests = 2
	case HuaweiDiskPostureOperation, HuaweiSnapshotPostureOperation, HuaweiCCEClusterOperation:
		minRequests = 1
	case "azure.containerservice.managed_clusters.get":
		attemptBudget = budget
	case AlibabaACKControlPlaneOperation:
		minRequests, attemptBudget = 2, budget
	case TencentTKEEndpointStatusOperation:
		minRequests = 3
	}
	return minRequests, attemptBudget
}

type ResourcePostureRead struct {
	Spec     ResourcePostureSpec
	Request  NativeRequest
	Identity string
}

func PlanResourcePosture(coverage []ResourcePostureSpec, cloud model.Provider, row map[string]any) (ResourcePostureRead, error) {
	native, _ := row["native"].(map[string]any)
	typ, _ := native["resource_type"].(string)
	typ = strings.ToLower(typ)
	var spec ResourcePostureSpec
	for _, entry := range coverage {
		if contains(entry.types, typ) {
			spec = entry
			break
		}
	}
	if spec.Operation == "" {
		return ResourcePostureRead{}, nil
	}
	id, _ := row["id"].(string)
	region, _ := row["region"].(string)
	scope, _ := row["scope"].(map[string]any)
	params := map[string]any{}
	read := ResourcePostureRead{Spec: spec, Request: NativeRequest{Operation: spec.Operation, Region: region, Params: params}, Identity: id}
	key := "instance_id"
	switch spec.Kind {
	case "cluster":
		key = "cluster_id"
	case "disk", "snapshot":
		key = spec.Kind + "_id"
	}
	invalid := func() (ResourcePostureRead, error) {
		return read, &Error{Code: "invalid_provider_response", ResourceID: id, Operation: spec.Operation, Message: "inventory row is missing an exact identity for the resource detail read"}
	}
	switch spec.Operation {
	case AWSRoleTrustOperation:
		parts := strings.SplitN(id, ":", 6)
		account, _ := scope["account_id"].(string)
		if len(parts) != 6 || parts[0] != "arn" || parts[2] != "iam" || parts[3] != "" || parts[4] != account || account == "" || !strings.HasPrefix(parts[5], "role/") {
			return invalid()
		}
		params["role_name"] = trimScopePrefix(id)
		read.Request.Region = ""
	case AWSCloudTrailEvidenceOperation:
		parts := strings.SplitN(id, ":", 6)
		if len(parts) != 6 || parts[0] != "arn" || parts[2] != "cloudtrail" || parts[3] != region || parts[4] != scope["account_id"] || !strings.HasPrefix(parts[5], "trail/") {
			return invalid()
		}
		params["trail_arn"] = id
	case AzureRoleDefinitionEvidenceOperation, AzureRoleAssignmentEvidenceOperation:
		parts := strings.Split(id, "/")
		if len(parts) < 7 || parts[0] != "" || !strings.EqualFold(parts[1], "subscriptions") || !strings.EqualFold(parts[2], fmt.Sprint(scope["subscription_id"])) ||
			!strings.EqualFold(strings.Join(parts[len(parts)-3:len(parts)-1], "/"), typ) {
			return invalid()
		}
		params["resource_id"] = id
		read.Request.Region = ""
	default:
		switch cloud {
		case model.ProviderAWS:
			name := trimScopePrefix(id)
			if strings.HasPrefix(id, "arn:") {
				parts := strings.SplitN(id, ":", 6)
				service, resource := "ec2", spec.Kind+"/"
				switch spec.Kind {
				case "cluster":
					service, resource = "eks", "cluster/"
				case "disk":
					resource = "volume/"
				case "network_interface":
					resource = "network-interface/"
				case "database":
					service, resource = "rds", "cluster:"
					if spec.Operation == AWSRDSInstanceTLSOperation {
						resource = "db:"
					}
				}
				if spec.Kind == "database" && len(parts) == 6 {
					name = strings.TrimPrefix(parts[5], resource)
				}
				account, _ := scope["account_id"].(string)
				if len(parts) != 6 || account == "" || parts[2] != service || parts[3] != region ||
					(parts[4] != account && !(spec.Kind == "snapshot" && parts[4] == "")) || parts[5] != resource+name {
					return invalid()
				}
			}
			read.Identity = name
			switch spec.Kind {
			case "cluster":
				key = "name"
			case "disk":
				key = "volume_id"
			case "network_interface":
				key = "network_interface_id"
			case "subnet":
				key = "subnet_id"
			case "snapshot":
				key = "snapshot_id"
			case "database":
				key = "db_cluster_identifier"
				if spec.Operation == AWSRDSInstanceTLSOperation {
					key = "db_instance_identifier"
				}
			}
			params[key] = name
		case model.ProviderGCP:
			prefix, locationType, resourceType, resourceKey := "//compute.googleapis.com/", "zones", "instances", "instance"
			if spec.Kind == "cluster" {
				prefix, locationType, resourceType, resourceKey = "//container.googleapis.com/", "locations", "clusters", "cluster"
			}
			rest, ok := strings.CutPrefix(id, prefix)
			parts := strings.Split(rest, "/")
			if !ok || len(parts) < 5 || parts[0] != "projects" || !gcpProjectMatchesScope(parts[1], scope) {
				return invalid()
			}
			locKey := "zone"
			switch spec.Kind {
			case "cluster":
				locKey = "location"
				if parts[2] == "zones" {
					locationType = "zones"
				}
			case "disk":
				locKey, resourceKey, resourceType = "location", "name", "disks"
				if parts[2] == "regions" {
					locationType = "regions"
				}
			case "snapshot":
				locKey, resourceKey, resourceType, locationType = "location", "name", "snapshots", "regions"
				if len(parts) == 5 && parts[2] == "global" {
					parts = []string{parts[0], parts[1], "global", "global", parts[3], parts[4]}
					locationType = "global"
				}
			}
			if len(parts) != 6 || parts[2] != locationType || parts[4] != resourceType {
				return invalid()
			}
			params["project_id"], params[locKey], params[resourceKey] = parts[1], parts[3], parts[5]
			read.Identity = parts[5]
		case model.ProviderAzure:
			parts := strings.Split(strings.TrimPrefix(id, "/"), "/")
			if len(parts) != 8 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[1], fmt.Sprint(scope["subscription_id"])) ||
				!strings.EqualFold(parts[2], "resourceGroups") || !strings.EqualFold(parts[4], "providers") || !strings.EqualFold(parts[5]+"/"+parts[6], typ) {
				return invalid()
			}
			params["subscription_id"], params["resource_group"], params["name"] = parts[1], parts[3], parts[7]
		case model.ProviderHuawei:
			if spec.Kind == "instance" {
				key = "server_id"
			}
			params["project_id"], params[key] = scope["project_id"], id
		default:
			params[key] = id
		}
	}
	for key, raw := range params {
		value, ok := raw.(string)
		forbidden := "/\\%?#\x00\r\n"
		if key == "resource_id" || key == "trail_arn" {
			forbidden = "\\%?#\x00\r\n"
		}
		if !ok || value == "" || value == "." || value == ".." || strings.ContainsAny(value, forbidden) {
			return invalid()
		}
	}
	if region == "" || region == "*" || (region == "global" && spec.Operation != GCPSnapshotPostureOperation && spec.Source != model.SourceIAM) {
		return invalid()
	}
	return read, nil
}

func gcpProjectMatchesScope(project string, scope map[string]any) bool {
	if project == "" || strings.ContainsAny(project, " /\t\r\n") {
		return false
	}
	scopeProject, _ := scope["project_id"].(string)
	if scopeProject != "" && project == scopeProject {
		return true
	}
	// Org- and folder-scoped Cloud Asset rows populate scope.project_id with a numeric
	// project number while resource IDs embed the string project ID; downstream GCP
	// detail readers verify ancestry against the configured organization/folder scope.
	if !isAllDigits(scopeProject) {
		return false
	}
	if org, _ := scope["organization_id"].(string); org != "" {
		return true
	}
	switch folders := scope["folder_ids"].(type) {
	case []string:
		for _, f := range folders {
			if f != "" {
				return true
			}
		}
	case []any:
		for _, f := range folders {
			if s, ok := f.(string); ok && s != "" {
				return true
			}
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
