package shared

import (
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

type NativeProductSpec struct {
	Suffix      string
	Domain      string
	Kinds       []string
	Source      model.Source
	Description string
}

var NativeProductTypeOverrides = map[string]map[string]struct{}{
	"aws.compute.list_instances": {
		"AWS::EC2::Instance": {},
		"ec2:instance":       {},
	},
	"aws.compute.list_disks": {
		"AWS::EC2::Volume": {},
		"ec2:volume":       {},
	},
	"aws.storage.list_buckets": {
		"AWS::S3::Bucket": {},
		"s3:bucket":       {},
	},
	"aws.network.list_resources": {
		"AWS::EC2::EIP":                             {},
		"AWS::EC2::NatGateway":                      {},
		"AWS::EC2::NetworkInterface":                {},
		"AWS::EC2::SecurityGroup":                   {},
		"AWS::EC2::Subnet":                          {},
		"AWS::EC2::VPC":                             {},
		"AWS::ElasticLoadBalancing::LoadBalancer":   {},
		"AWS::ElasticLoadBalancingV2::LoadBalancer": {},
		"ec2:eip":                             {},
		"ec2:nat-gateway":                     {},
		"ec2:network-interface":               {},
		"ec2:security-group":                  {},
		"ec2:subnet":                          {},
		"ec2:vpc":                             {},
		"elasticloadbalancing:loadbalancer":   {},
		"elasticloadbalancingv2:loadbalancer": {},
	},
	"aws.iam.list_resources": {
		"AWS::IAM::Group":  {},
		"AWS::IAM::Policy": {},
		"AWS::IAM::Role":   {},
		"AWS::IAM::User":   {},
		"iam:group":        {},
		"iam:policy":       {},
		"iam:role":         {},
		"iam:user":         {},
	},
	"aws.database.list_resources": {
		"AWS::ElastiCache::CacheCluster":     {},
		"AWS::ElastiCache::ReplicationGroup": {},
		"AWS::RDS::DBCluster":                {},
		"AWS::RDS::DBInstance":               {},
		"elasticache:cache-cluster":          {},
		"elasticache:replication-group":      {},
		"rds:cluster":                        {},
		"rds:db":                             {},
	},
	"aws.kubernetes.list_resources": {
		"AWS::EKS::Cluster":   {},
		"AWS::EKS::Nodegroup": {},
		"eks:cluster":         {},
		"eks:nodegroup":       {},
	},
	"aws.monitoring.list_alarms": {
		"AWS::CloudWatch::Alarm": {},
		"cloudwatch:alarm":       {},
	},
	"aws.logging.list_resources": {
		"AWS::Logs::LogGroup": {},
		"logs:log-group":      {},
	},
	"alibaba.compute.list_instances": {"ACS::ECS::Instance": {}},
	"alibaba.compute.list_disks":     {"ACS::ECS::Disk": {}},
	"alibaba.storage.list_buckets":   {"ACS::OSS::Bucket": {}},
	"alibaba.network.list_resources": {
		"ACS::ALB::LoadBalancer":  {},
		"ACS::ECS::SecurityGroup": {},
		"ACS::EIP::EipAddress":    {},
		"ACS::NAT::NatGateway":    {},
		"ACS::NLB::LoadBalancer":  {},
		"ACS::SLB::LoadBalancer":  {},
		"ACS::VPC::VPC":           {},
		"ACS::VPC::VSwitch":       {},
	},
	"alibaba.iam.list_resources": {
		"ACS::RAM::Group":  {},
		"ACS::RAM::Policy": {},
		"ACS::RAM::Role":   {},
		"ACS::RAM::User":   {},
	},
	"alibaba.database.list_resources": {
		"ACS::PolarDB::DBCluster": {},
		"ACS::RDS::DBInstance":    {},
		"ACS::Redis::DBInstance":  {},
	},
	"alibaba.kubernetes.list_resources": {"ACS::ACK::Cluster": {}},
	"alibaba.monitoring.list_alarms":    {"ACS::CMS::Alarm": {}},
	"alibaba.logging.list_resources": {
		"ACS::SLS::LogStore": {},
		"ACS::SLS::Project":  {},
	},
	"volcengine.compute.list_instances": {"Volcengine::ECS::Instance": {}},
	"volcengine.compute.list_disks":     {"Volcengine::StorageEBS::Volume": {}},
	"volcengine.storage.list_buckets":   {"Volcengine::TOS::Bucket": {}},
	"volcengine.iam.list_resources": {
		"Volcengine::IAM::Group":  {},
		"Volcengine::IAM::Policy": {},
		"Volcengine::IAM::Role":   {},
		"Volcengine::IAM::User":   {},
	},
}

var NativeProductCatalog = []NativeProductSpec{
	{Suffix: "compute.list_instances", Domain: "compute", Kinds: []string{"instance"}, Source: model.SourceResources, Description: "compute instances"},
	{Suffix: "compute.list_disks", Domain: "compute", Kinds: []string{"disk"}, Source: model.SourceResources, Description: "block storage disks"},
	{Suffix: "storage.list_buckets", Domain: "storage", Kinds: []string{"bucket"}, Source: model.SourceResources, Description: "object storage buckets"},
	{Suffix: "network.list_resources", Domain: "network", Kinds: []string{"network", "subnet", "security_group", "network_interface", "public_ip", "load_balancer"}, Source: model.SourceResources, Description: "VPCs, subnets, security groups, network interfaces, public IPs, and load balancers"},
	{Suffix: "iam.list_resources", Domain: "iam", Kinds: []string{"user", "role", "service_account", "policy", "binding"}, Source: model.SourceIAM, Description: "cloud-native IAM users, roles, service accounts, policies, and bindings"},
	{Suffix: "database.list_resources", Domain: "database", Kinds: []string{"database", "cache"}, Source: model.SourceResources, Description: "managed relational databases and Redis-like caches"},
	{Suffix: "kubernetes.list_resources", Domain: "kubernetes", Kinds: []string{"cluster", "node_pool"}, Source: model.SourceResources, Description: "managed Kubernetes clusters and node pools"},
	{Suffix: "monitoring.list_alarms", Domain: "monitoring", Kinds: []string{"alarm"}, Source: model.SourceResources, Description: "monitoring and alert-rule configuration"},
	{Suffix: "logging.list_resources", Domain: "logging", Kinds: []string{"log_project", "log_group", "log_index", "log_sink"}, Source: model.SourceResources, Description: "logging projects, groups, indexes, and delivery configuration"},
}

func NativeProductOperations(cloud model.Provider, backend string) []provider.Operation {
	operations := make([]provider.Operation, 0, len(NativeProductCatalog))
	for _, spec := range NativeProductCatalog {
		operations = append(operations, provider.Operation{
			Name:        NativeProductOperationName(cloud, spec),
			Provider:    cloud,
			Service:     backend,
			Description: fmt.Sprintf("List indexed %s through %s; returns normalized control-plane metadata", spec.Description, backend),
			Parameters:  CloneNativeSchema(NativeProductParameters(cloud)),
		})
	}
	return operations
}

func NativeProductFor(cloud model.Provider, operation string) (NativeProductSpec, bool) {
	for _, spec := range NativeProductCatalog {
		if operation == NativeProductOperationName(cloud, spec) {
			return spec, true
		}
	}
	return NativeProductSpec{}, false
}

func NativeProductOperationNames(cloud model.Provider, source model.Source) []string {
	names := make([]string, 0, len(NativeProductCatalog))
	for _, spec := range NativeProductCatalog {
		if spec.Source == source {
			names = append(names, NativeProductOperationName(cloud, spec))
		}
	}
	return names
}

func ValidateNativeProductRequest(cloud model.Provider, operation string, params map[string]any) error {
	return (provider.Operation{Name: operation, Parameters: NativeProductParameters(cloud)}).ValidateParams(params)
}

func CompleteNativeProduct(page provider.Page, err error, spec NativeProductSpec, operation string) (provider.Page, error) {
	if err != nil {
		return page, AttributeNativeProductError(err, operation)
	}
	rows := page.Rows[:0]
	for _, row := range page.Rows {
		domain, _ := row["domain"].(string)
		kind, _ := row["kind"].(string)
		if domain == spec.Domain && StringIn(spec.Kinds, kind) && NativeProductTypeAllowed(row, operation) {
			rows = append(rows, row)
		}
	}
	page.Rows = rows
	return page, nil
}

func NativeProductTypeAllowed(row map[string]any, operation string) bool {
	allowed, ok := NativeProductTypeOverrides[operation]
	if !ok {
		return true
	}
	native, ok := row["native"].(map[string]any)
	if !ok {
		return false
	}
	nativeType, _ := native["resource_type"].(string)
	_, ok = allowed[nativeType]
	return ok
}

func AttributeNativeProductError(err error, operation string) error {
	var providerErr *provider.Error
	if errors.As(err, &providerErr) {
		copy := *providerErr
		copy.Operation = operation
		return &copy
	}
	return fmt.Errorf("operation %q: %w", operation, err)
}

func NativeProductOperationName(cloud model.Provider, spec NativeProductSpec) string {
	return string(cloud) + "." + spec.Suffix
}

func NativeProductParameters(cloud model.Provider) map[string]any {
	stringParam := func() map[string]any { return map[string]any{"type": "string"} }
	switch cloud {
	case model.ProviderGCP:
		return map[string]any{"scope": stringParam()}
	case model.ProviderAzure:
		return map[string]any{
			"subscriptions":  map[string]any{"type": "array", "items": "string"},
			"resource_group": stringParam(),
			"name":           stringParam(),
			"location":       stringParam(),
		}
	case model.ProviderAlibaba:
		return map[string]any{
			"view":              stringParam(),
			"resource_id":       stringParam(),
			"resource_name":     stringParam(),
			"resource_group_id": stringParam(),
			"region":            stringParam(),
		}
	case model.ProviderHuawei:
		return map[string]any{
			"region":                stringParam(),
			"id":                    stringParam(),
			"name":                  stringParam(),
			"enterprise_project_id": stringParam(),
		}
	case model.ProviderTencent:
		return map[string]any{
			"view_id":        stringParam(),
			"resource_id":    stringParam(),
			"resource_alias": stringParam(),
			"region":         stringParam(),
			"zone":           stringParam(),
			"vpc_id":         stringParam(),
			"subnet_id":      stringParam(),
		}
	case model.ProviderVolcengine:
		return map[string]any{
			"resource_id":  stringParam(),
			"region":       stringParam(),
			"project_name": stringParam(),
		}
	default:
		return map[string]any{}
	}
}

func CloneNativeSchema(schema map[string]any) map[string]any {
	copy := make(map[string]any, len(schema))
	for name, raw := range schema {
		fields, _ := raw.(map[string]any)
		fieldCopy := make(map[string]any, len(fields))
		for key, value := range fields {
			fieldCopy[key] = value
		}
		copy[name] = fieldCopy
	}
	return copy
}
