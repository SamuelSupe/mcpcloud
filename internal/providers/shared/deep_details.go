package shared

import (
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
	"time"
)

type DeepDetailSpec struct {
	Operation   string
	Service     string
	Domain      string
	Kind        string
	Description string
	Parameters  map[string]any
	Required    []string
}

var DeepDetailCatalog = map[model.Provider][]DeepDetailSpec{
	model.ProviderAWS: {
		{Operation: "aws.rds.describe_db_instance", Service: "rds", Domain: "database", Kind: "database", Description: "Get one RDS DB instance", Parameters: DetailParameters("db_instance_identifier"), Required: []string{"db_instance_identifier"}},
		{Operation: "aws.eks.describe_cluster", Service: "eks", Domain: "kubernetes", Kind: "cluster", Description: "Get one EKS cluster", Parameters: DetailParameters("name"), Required: []string{"name"}},
	},
	model.ProviderGCP: {
		{Operation: "gcp.sql.instances.get", Service: "sqladmin", Domain: "database", Kind: "database", Description: "Get one Cloud SQL instance and optionally evaluate direct public connection settings for an external IPv4 address", Parameters: PublicIPv4DetailParameters("project_id", "instance"), Required: []string{"project_id", "instance"}},
		{Operation: "gcp.container.clusters.get", Service: "container", Domain: "kubernetes", Kind: "cluster", Description: "Get one GKE cluster", Parameters: DetailParameters("project_id", "location", "cluster"), Required: []string{"project_id", "location", "cluster"}},
	},
	model.ProviderAzure: {
		{Operation: "azure.dbforpostgresql.flexible_servers.get", Service: "dbforpostgresql", Domain: "database", Kind: "database", Description: "Get one Azure PostgreSQL Flexible Server and optionally evaluate its public connection settings for an external IPv4 address", Parameters: PublicIPv4DetailParameters("subscription_id", "resource_group", "name"), Required: []string{"subscription_id", "resource_group", "name"}},
		{Operation: "azure.containerservice.managed_clusters.get", Service: "containerservice", Domain: "kubernetes", Kind: "cluster", Description: "Get one AKS managed cluster", Parameters: DetailParameters("subscription_id", "resource_group", "name"), Required: []string{"subscription_id", "resource_group", "name"}},
	},
	model.ProviderAlibaba: {
		{Operation: "alibaba.rds.describe_db_instance_attribute", Service: "rds", Domain: "database", Kind: "database", Description: "Get one Alibaba Cloud RDS instance", Parameters: DetailParameters("db_instance_id"), Required: []string{"db_instance_id"}},
		{Operation: "alibaba.cs.describe_cluster_detail", Service: "cs", Domain: "kubernetes", Kind: "cluster", Description: "Get one ACK cluster", Parameters: DetailParameters("cluster_id"), Required: []string{"cluster_id"}},
		{Operation: "alibaba.redis.describe_instance_attribute", Service: "redis", Domain: "database", Kind: "cache", Description: "Get one Alibaba Redis instance without connection or configuration secrets", Parameters: DetailParameters("instance_id"), Required: []string{"instance_id"}},
		{Operation: AlibabaACKMonitoringOperation, Service: "cs", Domain: "kubernetes", Kind: "cluster", Description: "Get ACK metrics-server metadata and explicit CloudMonitor collection setting", Parameters: DetailParameters("cluster_id"), Required: []string{"cluster_id"}},
		{Operation: AlibabaPolarDBDetailOperation, Service: "polardb", Domain: "database", Kind: "database", Description: "Get one PolarDB cluster and safe node metadata", Parameters: DetailParameters("db_cluster_id"), Required: []string{"db_cluster_id"}},
	},
	model.ProviderHuawei: {
		{Operation: "huawei.rds.list_instances", Service: "rds", Domain: "database", Kind: "database", Description: "Get one Huawei Cloud RDS instance using the ID-filtered ListInstances API", Parameters: DetailParameters("project_id", "instance_id"), Required: []string{"project_id", "instance_id"}},
		{Operation: provider.HuaweiCCEClusterOperation, Service: "cce", Domain: "kubernetes", Kind: "cluster", Description: "Read one CCE cluster, control plane source rules, Secrets key ownership and audit configuration", Parameters: DetailParameters("project_id", "cluster_id"), Required: []string{"project_id", "cluster_id"}},
	},
	model.ProviderTencent: {
		{Operation: "tencent.cdb.describe_db_instances", Service: "cdb", Domain: "database", Kind: "database", Description: "Get one TencentDB for MySQL instance", Parameters: DetailParameters("instance_id"), Required: []string{"instance_id"}},
		{Operation: "tencent.tke.describe_cluster", Service: "tke", Domain: "kubernetes", Kind: "cluster", Description: "Get one TKE cluster", Parameters: DetailParameters("cluster_id"), Required: []string{"cluster_id"}},
	},
	model.ProviderVolcengine: {
		{Operation: "volcengine.rdsmysql.describe_db_instance_detail", Service: "rdsmysql", Domain: "database", Kind: "database", Description: "Get one Volcengine RDS MySQL instance", Parameters: DetailParameters("instance_id"), Required: []string{"instance_id"}},
		{Operation: "volcengine.redis.describe_db_instance_detail", Service: "redis", Domain: "database", Kind: "cache", Description: "Get one Volcengine Cache for Redis instance", Parameters: DetailParameters("instance_id"), Required: []string{"instance_id"}},
		{Operation: "volcengine.vke.list_clusters", Service: "vke", Domain: "kubernetes", Kind: "cluster", Description: "Get one VKE cluster using the ID-filtered ListClusters API", Parameters: DetailParameters("cluster_id"), Required: []string{"cluster_id"}},
		{Operation: "volcengine.tos.get_bucket_info", Service: "tos", Domain: "storage", Kind: "bucket", Description: "Get one Volcengine TOS bucket without listing objects", Parameters: DetailParameters("bucket_name"), Required: []string{"bucket_name"}},
	},
}

func DeepDetailOperations(cloud model.Provider) []provider.Operation {
	specs := DeepDetailCatalog[cloud]
	operations := make([]provider.Operation, 0, len(specs))
	for _, spec := range specs {
		op := provider.Operation{
			Name: spec.Operation, Provider: cloud, Service: spec.Service,
			Description: spec.Description + "; returns allow-listed normalized posture metadata",
			Parameters:  CloneNativeSchema(spec.Parameters),
		}
		switch spec.Operation {
		case "aws.rds.describe_db_instance", "aws.eks.describe_cluster":
			op.RequestsPerRead = 2
		case "alibaba.cs.describe_cluster_detail":
			op = OperationEvidence(op, "cs:DescribeClusterDetail", "attributes.related.control_plane_public_load_balancer_ids attributes.related.control_plane_private_load_balancer_ids attributes.related.control_plane_dns_vpc_ids attributes.posture.control_plane_internal_dns_enabled attributes.posture.public_endpoint_enabled attributes.posture.private_endpoint_enabled")
		case "azure.containerservice.managed_clusters.get":
			op = OperationEvidence(op, "Microsoft.ContainerService/managedClusters/read Microsoft.Insights/diagnosticSettings/read", "attributes.posture.audit_enabled attributes.posture.authorized_source_cidrs attributes.posture.customer_managed_secrets_encryption attributes.evidence")
			op.CollectsProviderPages = true
		case "gcp.container.clusters.get":
			op = OperationEvidence(op, "container.clusters.get", "attributes.posture.admin_activity_audit_enabled attributes.posture.configured_secrets_encryption_key_manager attributes.posture.control_plane_storage_key_manager")
		case "volcengine.vke.list_clusters":
			op = OperationEvidence(op, "vke:ListClusters", "attributes.posture.authorized_source_cidrs attributes.posture.public_endpoint_enabled attributes.posture.audit_enabled attributes.evidence.secrets_encryption_key_manager")
		case provider.HuaweiCCEClusterOperation:
			op = OperationEvidence(op, "cce:cluster:get vpc:securityGroups:get kms:cmk:get", "attributes.posture.secrets_encryption_key_manager attributes.posture.configured_public_source_cidrs attributes.posture.control_plane_source_rules attributes.related.control_plane_security_group_ids attributes.posture.audit_enabled attributes.posture.audit_log_retention_days attributes.evidence")
			op.RequestsPerRead = 4
		case "azure.storage.blob_containers.get":
			op = OperationEvidence(op, "Microsoft.Storage/storageAccounts/read Microsoft.Storage/storageAccounts/blobServices/containers/read", "attributes.source_ipv4_firewall_decision attributes.source_ipv4_anonymous_blob_read attributes.evidence")
		case "gcp.sql.instances.get":
			op = OperationEvidence(op, "cloudsql.instances.get", "attributes.posture.direct_public_network_decision attributes.posture.direct_public_plaintext_allowed_by_configuration attributes.evidence")
		case "azure.dbforpostgresql.flexible_servers.get":
			op = OperationEvidence(op, "Microsoft.DBforPostgreSQL/flexibleServers/read Microsoft.DBforPostgreSQL/flexibleServers/firewallRules/read Microsoft.DBforPostgreSQL/flexibleServers/configurations/read", "attributes.posture.direct_public_network_decision attributes.posture.direct_public_plaintext_allowed_by_configuration attributes.posture.password_authentication_enabled attributes.posture.entra_authentication_enabled attributes.evidence")
			op.CollectsProviderPages = true
		}
		operations = append(operations, op)
	}
	return operations
}

func DeepDetailFor(cloud model.Provider, operation string) (DeepDetailSpec, bool) {
	for _, spec := range DeepDetailCatalog[cloud] {
		if spec.Operation == operation {
			return spec, true
		}
	}
	return DeepDetailSpec{}, false
}

func DeepDetailOperationNames(cloud model.Provider) []string {
	specs := DeepDetailCatalog[cloud]
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		names = append(names, spec.Operation)
	}
	return names
}

func ValidateDeepDetailRequest(spec DeepDetailSpec, request provider.NativeRequest) error {
	operation := provider.Operation{Name: spec.Operation, Parameters: spec.Parameters}
	if err := operation.ValidateParams(request.Params); err != nil {
		return err
	}
	if request.PageToken != "" {
		if spec.Domain == "live_pods" {
			if _, err := PodContinuation(request, ""); err != nil {
				return err
			}
		} else {
			return &provider.Error{Code: "cursor_not_supported", Operation: spec.Operation, Message: "service detail operations do not accept a cursor"}
		}
	}
	for _, name := range spec.Required {
		value, err := NativeLiteral(request.Params, name)
		if err != nil {
			return &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
		}
		if strings.TrimSpace(value) == "" {
			return &provider.Error{Code: "missing_parameter", Operation: spec.Operation, Message: fmt.Sprintf("parameter %s is required", name)}
		}
	}
	return nil
}

func NewDeepDetailRow(cloud model.Provider, profile, id, name, service, nativeType, domain, kind, region, scopeID string) map[string]any {
	row := BaseRow(cloud, profile, id, name, service, nativeType, region, scopeID, time.Now().UTC())
	row["domain"] = domain
	row["kind"] = kind
	return row
}

func SetPosture(row map[string]any, key string, value any) {
	attributes := row["attributes"].(map[string]any)
	posture, _ := attributes["posture"].(map[string]any)
	if posture == nil {
		posture = map[string]any{}
		attributes["posture"] = posture
	}
	posture[key] = value
}

func SetPostureBool(row map[string]any, key string, value *bool) {
	if value != nil {
		SetPosture(row, key, *value)
	}
}

func SetRelated(row map[string]any, key string, values []string) {
	values = UniqueText(values, 100)
	if len(values) == 0 {
		return
	}
	attributes := row["attributes"].(map[string]any)
	related, _ := attributes["related"].(map[string]any)
	if related == nil {
		related = map[string]any{}
		attributes["related"] = related
	}
	related[key] = values
}

func UniqueText(values []string, limit int) []string {
	result := make([]string, 0, min(len(values), limit))
	for _, value := range values {
		if value != "" && !StringIn(result, value) {
			result = append(result, value)
			if len(result) == limit {
				break
			}
		}
	}
	return result
}
