package shared

import (
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
	"time"
)

type InstanceDetailSpec struct {
	Operation   string
	Service     string
	Description string
	Parameters  map[string]any
	Required    []string
}

var InstanceDetailCatalog = map[model.Provider]InstanceDetailSpec{
	model.ProviderAWS: {
		Operation: "aws.ec2.describe_instance", Service: "ec2",
		Description: "Get one EC2 instance through DescribeInstances",
		Parameters:  DetailParameters("instance_id"), Required: []string{"instance_id"},
	},
	model.ProviderGCP: {
		Operation: "gcp.compute.instances.get", Service: "compute",
		Description: "Get one Compute Engine instance through instances.get",
		Parameters:  DetailParameters("project_id", "zone", "instance"), Required: []string{"project_id", "zone", "instance"},
	},
	model.ProviderAzure: {
		Operation: "azure.compute.virtual_machines.get", Service: "compute",
		Description: "Get one Azure virtual machine through the Compute resource API",
		Parameters:  DetailParameters("subscription_id", "resource_group", "name"), Required: []string{"subscription_id", "resource_group", "name"},
	},
	model.ProviderAlibaba: {
		Operation: "alibaba.ecs.describe_instance_attribute", Service: "ecs",
		Description: "Get one Alibaba Cloud ECS instance through DescribeInstanceAttribute",
		Parameters:  DetailParameters("instance_id"), Required: []string{"instance_id"},
	},
	model.ProviderHuawei: {
		Operation: "huawei.ecs.show_server", Service: "ecs",
		Description: "Get one Huawei Cloud ECS server through ShowServer",
		Parameters:  DetailParameters("project_id", "server_id"), Required: []string{"project_id", "server_id"},
	},
	model.ProviderTencent: {
		Operation: "tencent.cvm.describe_instances", Service: "cvm",
		Description: "Get one Tencent Cloud CVM instance through DescribeInstances",
		Parameters:  DetailParameters("instance_id"), Required: []string{"instance_id"},
	},
	model.ProviderVolcengine: {
		Operation: "volcengine.ecs.describe_instances", Service: "ecs",
		Description: "Get one Volcengine ECS instance through DescribeInstances",
		Parameters:  DetailParameters("instance_id"), Required: []string{"instance_id"},
	},
}

func DetailParameters(names ...string) map[string]any {
	params := make(map[string]any, len(names))
	for _, name := range names {
		params[name] = map[string]any{"type": "string", "required": true}
	}
	return params
}

func InstanceDetailOperations(cloud model.Provider) []provider.Operation {
	spec, ok := InstanceDetailCatalog[cloud]
	if !ok {
		return nil
	}
	op := provider.Operation{
		Name: spec.Operation, Provider: cloud, Service: spec.Service,
		Description: spec.Description + "; returns allow-listed normalized metadata",
		Parameters:  CloneNativeSchema(spec.Parameters),
	}
	if cloud == model.ProviderAWS {
		op.RequestsPerRead = 2
	}
	return []provider.Operation{op}
}

func InstanceDetailFor(cloud model.Provider, operation string) (InstanceDetailSpec, bool) {
	spec, ok := InstanceDetailCatalog[cloud]
	return spec, ok && spec.Operation == operation
}

func InstanceDetailOperationNames(cloud model.Provider) []string {
	if spec, ok := InstanceDetailCatalog[cloud]; ok {
		return []string{spec.Operation}
	}
	return nil
}

func ValidateInstanceDetailRequest(spec InstanceDetailSpec, request provider.NativeRequest) error {
	operation := provider.Operation{Name: spec.Operation, Parameters: spec.Parameters}
	if err := operation.ValidateParams(request.Params); err != nil {
		return err
	}
	if request.PageToken != "" {
		return &provider.Error{Code: "cursor_not_supported", Operation: spec.Operation, Message: "instance detail operations do not accept a cursor"}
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

func ExactDetailRegion(requested string, configured []string, operation string) (string, error) {
	if requested != "" && requested != "*" {
		if !CloudRegionPattern.MatchString(requested) {
			return "", &provider.Error{Code: "invalid_region", Operation: operation, Message: "an exact valid region is required"}
		}
		if len(configured) > 0 && !StringIn(configured, "*") && !StringIn(configured, requested) {
			return "", &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: "region is outside the profile allowlist"}
		}
		return requested, nil
	}
	exact := make([]string, 0, len(configured))
	for _, region := range configured {
		if region != "" && region != "*" {
			exact = append(exact, region)
		}
	}
	if len(exact) == 1 {
		return exact[0], nil
	}
	return "", &provider.Error{Code: "missing_region", Operation: operation, Message: "an exact region is required when the profile does not configure exactly one region"}
}

func VerifyDetailRegion(actual, requested string, configured []string, operation string) (string, error) {
	actual = strings.ToLower(strings.TrimSpace(actual))
	if actual == "" || !CloudRegionPattern.MatchString(actual) {
		return "", &provider.Error{Code: "invalid_provider_response", Operation: operation, Message: "resource location is missing or invalid"}
	}
	if requested != "" && requested != "*" {
		if !CloudRegionPattern.MatchString(requested) {
			return "", &provider.Error{Code: "invalid_region", Operation: operation, Message: "an exact valid region is required"}
		}
		if !strings.EqualFold(actual, requested) {
			return "", &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: "resource location does not match the requested region"}
		}
	}
	if len(configured) > 0 {
		allowed := false
		for _, region := range configured {
			if region == "*" || strings.EqualFold(actual, region) {
				allowed = true
				break
			}
		}
		if !allowed {
			return "", &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: "resource location is outside the profile allowlist"}
		}
	}
	return actual, nil
}

func ExactDetailScope(configured []string, requested, operation, label string) (string, error) {
	if strings.TrimSpace(requested) == "" {
		return "", &provider.Error{Code: "missing_parameter", Operation: operation, Message: fmt.Sprintf("parameter %s is required", label)}
	}
	if len(configured) == 0 {
		return "", &provider.Error{Code: "capability_unavailable", Operation: operation, Message: fmt.Sprintf("resource detail requires a configured %s scope", label)}
	}
	wanted := ScopeTail(requested)
	for _, candidate := range configured {
		if candidate == requested || ScopeTail(candidate) == wanted {
			return wanted, nil
		}
	}
	return "", &provider.Error{Code: "scope_not_allowed", Operation: operation, Message: fmt.Sprintf("%s is outside the profile allowlist", label)}
}

func SingleDetailAccount(profile config.Profile, operation string) (string, error) {
	if len(profile.Scopes.Accounts) != 1 {
		return "", &provider.Error{Code: "capability_unavailable", Operation: operation, Message: "resource detail requires exactly one configured account scope"}
	}
	return profile.Scopes.Accounts[0], nil
}

func NewInstanceDetailRow(cloud model.Provider, profile, id, name, service, nativeType, region, scopeID string) map[string]any {
	row := BaseRow(cloud, profile, id, name, service, nativeType, region, scopeID, time.Now().UTC())
	row["domain"] = "compute"
	row["kind"] = "instance"
	return row
}

func SetDetailTime(row map[string]any, key, value string, layouts ...string) {
	if value == "" {
		return
	}
	for _, layout := range layouts {
		if parsed, err := time.Parse(layout, value); err == nil {
			row[key] = parsed.UTC().Format(time.RFC3339Nano)
			return
		}
	}
}

func AppendUniqueText(values []string, value string) []string {
	if value == "" || StringIn(values, value) {
		return values
	}
	return append(values, value)
}

func AttributeInstanceDetailError(err error, operation string) error {
	if err == nil {
		return nil
	}
	var providerErr *provider.Error
	if errors.As(err, &providerErr) {
		copy := *providerErr
		copy.Operation = operation
		return &copy
	}
	return &provider.Error{Code: "provider_api_error", Operation: operation, Message: err.Error()}
}
