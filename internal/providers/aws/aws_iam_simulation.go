package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

const awsIAMSimulationOperation = "aws.iam.simulate_principal_policy"

var awsIAMExactAction = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9]+$`)

func awsIAMSimulationSpec() provider.Operation {
	params := shared.DetailParameters("principal_arn", "action", "resource_arn")
	params["source_ip"] = map[string]any{"type": "string", "description": "Optional source address for aws:SourceIp"}
	params["transport"] = map[string]any{"type": "string", "description": "Optional http or https for aws:SecureTransport"}
	params["at_time"] = map[string]any{"type": "string", "description": "Optional RFC3339 time for aws:CurrentTime"}
	op := shared.Operation(awsIAMSimulationOperation, model.ProviderAWS, "iam", "Read an identity policy simulation for one exact action and account-owned resource", params)
	op.RequestsPerRead = 2
	return shared.OperationEvidence(op, "iam:SimulatePrincipalPolicy", "attributes.action attributes.simulated_context_keys attributes.simulation_decision attributes.missing_context_keys attributes.organizations_allows attributes.permissions_boundary_allows attributes.evidence")
}

func (a *awsAdapter) readIAMSimulation(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsIAMSimulationSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one identity policy simulation returns one row"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "IAM simulation requires identity verification and one IAM request"}
	}
	if services := a.profile.Services; len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "iam") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam"}
	}
	id, _ := shared.NativeLiteral(req.Params, "principal_arn")
	target, _ := shared.NativeLiteral(req.Params, "resource_arn")
	action, _ := shared.NativeLiteral(req.Params, "action")
	principal, principalErr := arn.Parse(id)
	resource, resourceErr := arn.Parse(target)
	kind, name, _ := strings.Cut(principal.Resource, "/")
	if principalErr != nil || resourceErr != nil || principal.Service != "iam" || principal.Region != "" ||
		(kind != "user" && kind != "role") || name == "" || resource.Resource == "" || resource.Service == "" ||
		!awsIAMExactAction.MatchString(action) || strings.ContainsAny(id+target, "*?") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected exact IAM user or role ARN, action, and resource ARN"}
	}
	var entries []types.ContextEntry
	var contextKeys []string
	add := func(key string, typ types.ContextKeyTypeEnum, value string) {
		entries = append(entries, types.ContextEntry{ContextKeyName: &key, ContextKeyType: typ, ContextKeyValues: []string{value}})
		contextKeys = append(contextKeys, key)
	}
	if raw, ok := req.Params["source_ip"].(string); ok {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Zone() != "" {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "source_ip must be an exact IP address"}
		}
		add("aws:SourceIp", "ip", addr.Unmap().String())
	}
	if raw, ok := req.Params["transport"].(string); ok {
		switch raw {
		case "https":
			add("aws:SecureTransport", "boolean", "true")
		case "http":
			add("aws:SecureTransport", "boolean", "false")
		default:
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "transport must be http or https"}
		}
	}
	if raw, ok := req.Params["at_time"].(string); ok {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "at_time must be an RFC3339 timestamp"}
		}
		add("aws:CurrentTime", "date", t.UTC().Format(time.RFC3339Nano))
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if principal.AccountID != account || resource.AccountID != account || principal.Partition != resource.Partition {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "principal and resource must belong to the configured AWS account and partition"}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if resource.Region != "" && resource.Region != region {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "resource must belong to the selected AWS region"}
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	out, err := iam.NewFromConfig(cfg).SimulatePrincipalPolicy(ctx, &iam.SimulatePrincipalPolicyInput{
		ContextEntries: entries, PolicySourceArn: &id, ActionNames: []string{action}, ResourceArns: []string{target},
	})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "IAM identity policy simulation", err)
	}
	if out.IsTruncated || len(out.EvaluationResults) != 1 {
		return page, shared.InvalidDatabaseResponse(op.Name, "IAM did not return one complete simulation result")
	}
	result := out.EvaluationResults[0]
	decision := string(result.EvalDecision)
	if !strings.EqualFold(awsbase.ToString(result.EvalActionName), action) || awsbase.ToString(result.EvalResourceName) != target ||
		(decision != "allowed" && decision != "implicitDeny" && decision != "explicitDeny") {
		return page, shared.InvalidDatabaseResponse(op.Name, "IAM did not return a matching simulation decision")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, shared.LastName(id), "iam", "AWS::IAM::PolicySimulation", "iam", "permission_evaluation", "global", account)
	row["principal"], row["resource_id"] = id, target
	attrs := row["attributes"].(map[string]any)
	attrs["action"] = action
	if len(contextKeys) > 0 {
		attrs["simulated_context_keys"] = contextKeys
	}
	attrs["evidence"] = map[string]any{"effective_access": "not_collected"}
	if len(result.MissingContextValues) > 0 {
		attrs["missing_context_keys"] = result.MissingContextValues
		attrs["simulation_decision"] = "unknown"
	} else {
		attrs["simulation_decision"] = decision
	}
	if result.OrganizationsDecisionDetail != nil {
		attrs["organizations_allows"] = result.OrganizationsDecisionDetail.AllowedByOrganizations
	}
	if result.PermissionsBoundaryDecisionDetail != nil {
		attrs["permissions_boundary_allows"] = result.PermissionsBoundaryDecisionDetail.AllowedByPermissionsBoundary
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
