package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func RegionalDiskOperations(cloud model.Provider) []provider.Operation {
	service := map[model.Provider]string{model.ProviderAlibaba: "ecs", model.ProviderHuawei: "evs", model.ProviderTencent: "cbs", model.ProviderVolcengine: "storage_ebs"}[cloud]
	var result []provider.Operation
	for _, entry := range provider.ResourcePostureCoverage(cloud) {
		if entry.Kind != "disk" && entry.Kind != "snapshot" {
			continue
		}
		id := entry.Kind + "_id"
		op := Operation(entry.Operation, cloud, service, "Read one "+entry.Kind+"'s supported configuration and resource relationships", DetailParameters(id))
		op.RequestsPerRead = 2
		switch cloud {
		case model.ProviderAlibaba:
			op.RequestsPerRead = 4
		case model.ProviderVolcengine:
			op.RequestsPerRead = 5
		case model.ProviderTencent:
			op.RequestsPerRead = 3
		case model.ProviderHuawei:
			op.Parameters = DetailParameters(id, "project_id")
			op.RequestsPerRead = 2
			if entry.Kind == "snapshot" {
				op.RequestsPerRead = 3
			}
		}
		op.Permissions = entry.Permissions
		for _, field := range entry.Fields {
			op.ResultFields = append(op.ResultFields, "attributes."+field)
		}
		op.ResultFields = append(op.ResultFields, "attributes.evidence")
		result = append(result, op)
	}
	return result
}

type RegionalDiskRead struct {
	Operation provider.Operation
	Target    GroupRuleTarget
	Kind      string
	Id        string
}

func PlanRegionalDiskRead(profile config.Profile, name string, cloud model.Provider, req provider.NativeRequest) (RegionalDiskRead, error) {
	for _, op := range RegionalDiskOperations(cloud) {
		if op.Name != req.Operation {
			continue
		}
		if err := op.ValidateParams(req.Params); err != nil {
			return RegionalDiskRead{}, DeepParameterError(op.Name, err)
		}
		if req.PageToken != "" {
			return RegionalDiskRead{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "detail read returns one resource"}
		}
		if req.RequestBudget == 1 && cloud != model.ProviderHuawei {
			return RegionalDiskRead{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for disk evidence"}
		}
		if len(profile.Services) > 0 && !StringIn(profile.Services, "*") && !StringIn(profile.Services, "compute") && !StringIn(profile.Services, op.Service) {
			return RegionalDiskRead{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow compute or disk posture"}
		}
		kind := "disk"
		if _, ok := op.Parameters["snapshot_id"]; ok {
			kind = "snapshot"
		}
		id, err := NativeLiteral(req.Params, kind+"_id")
		if err != nil || !CloudRegionPattern.MatchString(id) {
			return RegionalDiskRead{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact resource ID"}
		}
		region, err := ExactDetailRegion(req.Region, profile.Regions, op.Name)
		if err != nil {
			return RegionalDiskRead{}, err
		}
		var scope string
		if cloud == model.ProviderHuawei {
			project, _ := NativeLiteral(req.Params, "project_id")
			scope, err = ExactDetailScope(profile.Scopes.Projects, project, op.Name, "project_id")
		} else {
			scope, err = SingleDetailAccount(profile, op.Name)
		}
		return RegionalDiskRead{op, GroupRuleTarget{Cloud: cloud, Profile: name, Op: op.Name, Region: region, Account: scope}, kind, id}, err
	}
	return RegionalDiskRead{}, &provider.Error{Code: "operation_not_registered", Operation: req.Operation, Message: "disk operation is not registered"}
}

func (r RegionalDiskRead) Row(id, name, nativeType string, encrypted *bool, keyPresent bool) (map[string]any, error) {
	if id == "" {
		return nil, DeepNotFound(r.Operation.Name, r.Kind)
	}
	if r.Id != id {
		return nil, r.Target.InvalidResponse("disk service returned a different resource")
	}
	row := NewDeepDetailRow(r.Target.Cloud, r.Target.Profile, id, name, r.Operation.Service, nativeType, "compute", r.Kind, r.Target.Region, r.Target.Account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"encrypted": "unavailable", "encryption_key_manager": "not_collected"}
	attrs["evidence"] = evidence
	if encrypted != nil {
		attrs["encrypted"], evidence["encrypted"] = *encrypted, "collected"
		if !*encrypted {
			evidence["encryption_key_manager"] = "not_applicable"
		}
	}
	if keyPresent && (encrypted == nil || *encrypted) {
		attrs["encryption_key_reference_present"] = true
	}
	return row, nil
}
