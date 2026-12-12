package provider

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const AzureProviderOperationsCatalog = "azure.authorization.get_provider_operations"

const GCPPredefinedRoleOperation = "gcp.iam.get_predefined_role"

type Capability struct {
	Provider          model.Provider `json:"provider"`
	Profile           string         `json:"profile,omitempty"`
	Source            model.Source   `json:"source"`
	Domains           []string       `json:"domains,omitempty"`
	Kinds             []string       `json:"kinds,omitempty"`
	Operations        []string       `json:"operations,omitempty"`
	Status            string         `json:"status"`
	Notes             string         `json:"notes,omitempty"`
	QueryFields       []string       `json:"query_fields,omitempty"`
	Permissions       []string       `json:"permissions,omitempty"`
	QueryOperation    string         `json:"query_operation,omitempty"`
	BackupOperation   string         `json:"backup_query_operation,omitempty"`
	BackupPermissions []string       `json:"backup_query_permissions,omitempty"`
}

type Operation struct {
	Name                  string         `json:"name"`
	Provider              model.Provider `json:"provider"`
	Service               string         `json:"service"`
	Description           string         `json:"description"`
	Parameters            map[string]any `json:"parameters"`
	ResultFields          []string       `json:"result_fields,omitempty"`
	Permissions           []string       `json:"permissions,omitempty"`
	RequestsPerRead       int            `json:"-"`
	CollectsProviderPages bool           `json:"-"`
}

func (o Operation) ValidateParams(params map[string]any) error {
	if len(params) > 64 {
		return fmt.Errorf("operation %q accepts at most 64 parameters", o.Name)
	}
	totalSize := 0
	for name, value := range params {
		rawSchema, ok := o.Parameters[name]
		if !ok {
			return fmt.Errorf("operation %q does not accept parameter %q", o.Name, name)
		}
		schema, ok := rawSchema.(map[string]any)
		if !ok {
			return fmt.Errorf("operation %q has an invalid schema for parameter %q", o.Name, name)
		}
		typeName, _ := schema["type"].(string)
		switch typeName {
		case "string":
			text, ok := value.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", name)
			}
			if len(text) > 4096 || strings.ContainsRune(text, '\x00') {
				return fmt.Errorf("parameter %q is too large or contains an invalid character", name)
			}
			totalSize += len(text)
		case "array":
			kind := reflect.Invalid
			if value != nil {
				kind = reflect.ValueOf(value).Kind()
			}
			if kind != reflect.Array && kind != reflect.Slice {
				return fmt.Errorf("parameter %q must be an array", name)
			}
			if reflect.ValueOf(value).Len() > 128 {
				return fmt.Errorf("parameter %q accepts at most 128 values", name)
			}
			items, _ := schema["items"].(string)
			if items == "string" {
				v := reflect.ValueOf(value)
				for i := 0; i < v.Len(); i++ {
					text, ok := v.Index(i).Interface().(string)
					if !ok {
						return fmt.Errorf("parameter %q values must be strings", name)
					}
					if len(text) > 4096 || strings.ContainsRune(text, '\x00') {
						return fmt.Errorf("parameter %q contains a value that is too large or invalid", name)
					}
					totalSize += len(text)
				}
			}
		default:
			return fmt.Errorf("operation %q has unsupported parameter type %q", o.Name, typeName)
		}
		if totalSize > 1<<20 {
			return fmt.Errorf("operation %q parameter data exceeds 1 MiB", o.Name)
		}
	}
	return nil
}

type QueryRequest struct {
	Source        model.Source
	Region        string
	Accounts      []string
	Metrics       []string
	Start         *time.Time
	End           *time.Time
	Step          time.Duration
	Limit         int
	PageToken     string
	RequestBudget int
}

type Page struct {
	Rows       []map[string]any
	NextToken  string
	Scanned    int
	Requests   int
	Incomplete *Error // The provider returned usable rows but could not enumerate the entire target.
}

type NativeRequest struct {
	Operation     string
	Region        string
	Params        map[string]any
	PageToken     string
	Limit         int
	RequestBudget int
}

type Adapter interface {
	Provider() model.Provider
	Profile() string
	Capabilities() []Capability
	Operations() []Operation
	Readiness(context.Context) model.ProfileStatus
	Query(context.Context, QueryRequest) (Page, error)
	NativeRead(context.Context, NativeRequest) (Page, error)
}

type Error struct {
	Code       string
	Message    string
	Operation  string
	ResourceID string
	Retryable  bool
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

type Registry struct {
	adapters map[string]Adapter
}

func NewRegistry(adapters ...Adapter) (*Registry, error) {
	r := &Registry{adapters: map[string]Adapter{}}
	for _, adapter := range adapters {
		if adapter == nil {
			continue
		}
		name := adapter.Profile()
		if name == "" {
			return nil, fmt.Errorf("provider adapter has an empty profile")
		}
		if _, exists := r.adapters[name]; exists {
			return nil, fmt.Errorf("duplicate provider profile %q", name)
		}
		r.adapters[name] = adapter
	}
	return r, nil
}

func (r *Registry) Get(profile string) (Adapter, bool) {
	adapter, ok := r.adapters[profile]
	return adapter, ok
}

func (r *Registry) Profiles() []string {
	names := make([]string, 0, len(r.adapters))
	for name := range r.adapters {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (r *Registry) Capabilities() []Capability {
	var capabilities []Capability
	for _, name := range r.Profiles() {
		for _, capability := range r.adapters[name].Capabilities() {
			capability.Profile = name
			capabilities = append(capabilities, capability)
		}
	}
	return capabilities
}

// BaselineCapabilities describes connectors compiled into the binary. It is
// intentionally separate from Registry.Capabilities, whose statuses also
// reflect each configured profile's prerequisites.
func BaselineCapabilities() []Capability {
	result := make([]Capability, 0, len(model.Providers)*len(model.Sources))
	for _, cloud := range model.Providers {
		result = append(result,
			Capability{Provider: cloud, Source: model.SourceResources, Domains: append([]string(nil), CoreDomains[:8]...), Kinds: InventoryKindsFor(cloud), Status: "inventory", Notes: "compiled read-only control-plane inventory connector; live coverage depends on indexing, permissions, and account configuration"},
			Capability{Provider: cloud, Source: model.SourceIAM, Domains: []string{"iam"}, Kinds: IAMKindsFor(cloud), Status: "inventory", Notes: "compiled cloud-native IAM inventory connector; enterprise directories are excluded"},
			Capability{Provider: cloud, Source: model.SourceMetrics, Domains: []string{"monitoring"}, Kinds: []string{"metric"}, Status: "available", Notes: "compiled read-only metric connector; inspect profile capabilities for provider-specific prerequisites"},
			Capability{Provider: cloud, Source: model.SourceCosts, Domains: []string{"cost"}, Kinds: []string{"cost_record"}, Status: "available", Notes: "compiled read-only billing connector; inspect profile capabilities for provider-specific prerequisites"},
			NetworkRuleCapability(cloud),
			StorageAccessCapability(cloud),
			DatabasePostureCapability(cloud),
			AuditPostureCapability(cloud),
		)
	}
	return result
}

const AWSSecurityGroupRulesOperation = "aws.ec2.describe_security_group_rules"
const AzureSecurityGroupRulesOperation = "azure.network.security_groups.list"
const GCPFirewallRulesOperation = "gcp.compute.firewalls.list"
const HuaweiSecurityGroupRulesOperation = "huawei.vpc.list_security_group_rules"
const AlibabaSecurityGroupRulesOperation = "alibaba.ecs.describe_security_group_attribute"
const TencentSecurityGroupRulesOperation = "tencent.vpc.describe_security_group_policies"
const VolcengineSecurityGroupRulesOperation = "volcengine.vpc.describe_security_group_attributes"

func NetworkRuleCapability(cloud model.Provider) Capability {
	capability := Capability{Provider: cloud, Source: model.SourceNetworkRules, Domains: []string{"network"}, Kinds: []string{"network_rule"}, Status: "unsupported", Notes: "normalized network rules are not implemented by this provider"}
	switch cloud {
	case model.ProviderAWS:
		capability.Status = "available"
		capability.Notes = "requires one configured AWS account, the network domain or ec2 service, and an exact region per target; reports group rules without evaluating public reachability"
		capability.QueryOperation = AWSSecurityGroupRulesOperation
		capability.Operations = []string{AWSSecurityGroupRulesOperation}
		capability.Permissions = []string{"ec2:DescribeSecurityGroupRules"}
		capability.QueryFields = []string{"attributes.icmp_type", "attributes.icmp_code", "attributes.peer_group_id", "attributes.peer_account_id", "attributes.peer_prefix_list_id"}
	case model.ProviderAzure:
		capability.Status = "available"
		capability.Notes = "requires configured subscriptions and the network domain; includes default and custom rules, one row per destination port range"
		capability.QueryOperation = AzureSecurityGroupRulesOperation
		capability.Operations = []string{"azure.network.security_groups.get"}
		capability.Permissions = []string{"Microsoft.Network/networkSecurityGroups/read"}
		capability.QueryFields = []string{"attributes.priority", "attributes.default_rule", "attributes.source_addresses", "attributes.destination_addresses", "attributes.source_ports", "attributes.source_group_ids", "attributes.destination_group_ids"}
	case model.ProviderGCP:
		capability.Status = "available"
		capability.Notes = "requires an explicit project and the network domain or compute service; reads global VPC firewall rules and their enabled state"
		capability.QueryOperation = GCPFirewallRulesOperation
		capability.Operations = []string{"gcp.compute.firewalls.get", "gcp.compute.networks.get_effective_firewalls"}
		capability.Permissions = []string{"compute.firewalls.list"}
		capability.QueryFields = []string{"attributes.priority", "attributes.source_addresses", "attributes.destination_addresses", "attributes.source_tags", "attributes.target_tags", "attributes.source_service_accounts", "attributes.target_service_accounts"}
	case model.ProviderHuawei:
		capability.Status = "available"
		capability.Notes = "requires an explicit project and exact region per target; reads regional VPC V3 security group rules"
		capability.QueryOperation = HuaweiSecurityGroupRulesOperation
		capability.Operations = []string{HuaweiSecurityGroupRulesOperation}
		capability.Permissions = []string{"vpc:securityGroupRules:list"}
		capability.QueryFields = []string{"attributes.priority", "attributes.ip_family", "attributes.peer_group_id", "attributes.peer_address_group_id"}
	case model.ProviderAlibaba, model.ProviderTencent, model.ProviderVolcengine:
		capability.Status = "available"
		capability.Notes = "requires one configured account and an exact region per target; verifies the caller account and reads regional group inventory and rule pages"
		capability.QueryFields = []string{"attributes.priority", "attributes.peer_cidrs", "attributes.peer_group_id"}
		switch cloud {
		case model.ProviderAlibaba:
			capability.QueryOperation = AlibabaSecurityGroupRulesOperation
			capability.Permissions = []string{"ecs:DescribeSecurityGroups", "ecs:DescribeSecurityGroupAttribute"}
			capability.QueryFields = append(capability.QueryFields, "attributes.peer_account_id", "attributes.peer_prefix_list_id", "attributes.local_cidrs", "attributes.local_group_id", "attributes.local_prefix_list_id", "attributes.source_port_range", "attributes.port_list_id")
		case model.ProviderTencent:
			capability.QueryOperation = TencentSecurityGroupRulesOperation
			capability.Permissions = []string{"sts:GetCallerIdentity", "vpc:DescribeSecurityGroups", "vpc:DescribeSecurityGroupPolicies"}
			capability.QueryFields = append(capability.QueryFields, "attributes.policy_index", "attributes.policy_version", "attributes.peer_address_template_id", "attributes.peer_address_template_group_id", "attributes.service_template_id", "attributes.service_template_group_id", "attributes.port_ranges")
		case model.ProviderVolcengine:
			capability.QueryOperation = VolcengineSecurityGroupRulesOperation
			capability.Permissions = []string{"vpc:DescribeSecurityGroups", "vpc:DescribeSecurityGroupAttributes"}
			capability.QueryFields = append(capability.QueryFields, "attributes.peer_prefix_list_id", "attributes.peer_prefix_list_cidrs", "attributes.local_cidr", "attributes.source_port_from", "attributes.source_port_to")
		}
		capability.Operations = []string{capability.QueryOperation}
	}
	if capability.Status == "available" {
		capability.QueryFields = append([]string{
			"attributes.rule_id", "attributes.group_id", "attributes.direction", "attributes.action", "attributes.enabled",
			"attributes.protocol", "attributes.port_from", "attributes.port_to", "attributes.peer_cidr", "attributes.any_source_address",
		}, capability.QueryFields...)
	}
	return capability
}

func (r *Registry) Operations() []Operation {
	seen := map[string]bool{}
	var operations []Operation
	for _, name := range r.Profiles() {
		for _, operation := range r.adapters[name].Operations() {
			if !seen[operation.Name] {
				seen[operation.Name] = true
				operations = append(operations, operation)
			}
		}
	}
	sort.Slice(operations, func(i, j int) bool { return operations[i].Name < operations[j].Name })
	return operations
}

func (r *Registry) Statuses(ctx context.Context, cloud model.Provider) []model.ProfileStatus {
	statuses := make([]model.ProfileStatus, 0, len(r.adapters))
	for _, name := range r.Profiles() {
		adapter := r.adapters[name]
		if cloud == "" || adapter.Provider() == cloud {
			statuses = append(statuses, adapter.Readiness(ctx))
		}
	}
	return statuses
}

type Factory func(name string, profile config.Profile) (Adapter, error)

var factories = map[model.Provider]Factory{}

func RegisterFactory(provider model.Provider, factory Factory) {
	if factory == nil {
		panic("provider factory cannot be nil")
	}
	if _, exists := factories[provider]; exists {
		panic("provider factory already registered: " + string(provider))
	}
	factories[provider] = factory
}

// HasFactory reports whether a provider adapter was compiled and registered.
func HasFactory(p model.Provider) bool {
	_, ok := factories[p]
	return ok
}

// RegisteredProviders returns the sorted list of providers compiled into this binary.
func RegisteredProviders() []model.Provider {
	out := make([]model.Provider, 0, len(factories))
	for p := range factories {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// NewAdapter constructs an unscoped adapter for profile using its registered factory.
func NewAdapter(name string, profile config.Profile) (Adapter, error) {
	factory, ok := factories[profile.Provider]
	if !ok {
		return nil, fmt.Errorf("provider %q has no adapter factory", profile.Provider)
	}
	return factory(name, profile)
}

func FromConfig(cfg config.Config) (*Registry, error) {
	adapters := make([]Adapter, 0, len(cfg.Profiles))
	for _, name := range cfg.ProfileNames() {
		profile := cfg.Profiles[name]
		factory, ok := factories[profile.Provider]
		if !ok {
			return nil, fmt.Errorf("provider %q has no adapter factory", profile.Provider)
		}
		adapter, err := factory(name, profile)
		if err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
		adapters = append(adapters, newScopedAdapter(adapter, profile))
	}
	return NewRegistry(adapters...)
}

var CoreDomains = []string{"compute", "storage", "network", "iam", "database", "kubernetes", "monitoring", "logging", "cost"}

var CoreKinds = []string{
	"instance", "disk", "snapshot", "bucket", "container", "access_point", "network", "network_interface", "subnet", "security_group", "network_rule", "public_ip", "nat_gateway", "load_balancer",
	"user", "group", "role", "service_account", "policy", "binding", "database", "cache", "cluster", "node_pool",
	"metric", "alarm", "log_project", "log_group", "log_index", "log_sink", "cost_record",
}

var InventoryKinds = []string{
	"instance", "disk", "snapshot", "bucket", "network", "subnet", "security_group", "public_ip", "load_balancer",
	"user", "role", "service_account", "policy", "binding", "database", "cache", "cluster", "node_pool",
	"alarm", "log_project", "log_group", "log_index", "log_sink",
}

func IAMKindsFor(cloud model.Provider) []string {
	kinds := []string{"user", "role", "service_account", "policy", "binding"}
	if cloud == model.ProviderAWS {
		return append(kinds, "group")
	}
	return kinds
}

// InventoryKindsFor includes provider-specific kinds exposed by indexed inventory.
func InventoryKindsFor(cloud model.Provider) []string {
	kinds := append([]string(nil), InventoryKinds...)
	switch cloud {
	case model.ProviderAWS:
		return append(kinds, "network_interface", "nat_gateway", "group")
	case model.ProviderAzure:
		return append(kinds, "container")
	case model.ProviderTencent:
		return append(kinds, "nat_gateway")
	default:
		return kinds
	}
}
