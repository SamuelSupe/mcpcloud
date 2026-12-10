package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"strings"
	"time"
)

const awsStoredReachabilityOperation = "aws.ec2.get_network_insights_analysis_evidence"

func awsStoredReachabilitySpec() provider.Operation {
	params := shared.DetailParameters("analysis_id")
	params["return_route_table_id"] = map[string]any{"type": "string", "description": "Verify the current entries for destinations recorded on this return-path route table"}
	params["load_balancer_arn"] = map[string]any{"type": "string", "description": "Optional current ELBv2 configuration for a load balancer referenced by this analysis"}
	op := shared.Operation(awsStoredReachabilityOperation, model.ProviderAWS, "ec2", "Read a historical Reachability Analyzer result for one owned analysis and optionally verify a referenced load balancer or return route table", params)
	op.RequestsPerRead, op.CollectsProviderPages = 2, true
	return shared.OperationEvidence(op, "ec2:DescribeNetworkInsightsAnalyses ec2:DescribeRouteTables elasticloadbalancing:DescribeLoadBalancers elasticloadbalancing:DescribeListeners", "attributes.configuration_path_found attributes.analysis_started_at attributes.forward_path_component_count attributes.return_path_component_count attributes.forward_path attributes.return_path attributes.current_return_routes attributes.current_load_balancer attributes.current_load_balancer_listeners attributes.observed_load_balancer_listeners attributes.evidence")
}

func (a *awsAdapter) readStoredReachability(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsStoredReachabilitySpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one stored analysis returns one row"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "stored reachability requires account verification and a product read"}
	}
	if !shared.NetworkServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow network or ec2"}
	}
	id, _ := shared.NativeLiteral(req.Params, "analysis_id")
	if !strings.HasPrefix(id, "nia-") || !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one existing network insights analysis ID"}
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	table, hasTable := req.Params["return_route_table_id"].(string)
	if hasTable && (!strings.HasPrefix(table, "rtb-") || len(table) <= 4 || !shared.CloudRegionPattern.MatchString(table)) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one route table ID"}
	}
	lb, hasLB := req.Params["load_balancer_arn"].(string)
	if hasLB {
		if !shared.NetworkServiceAllowed(a.profile, "elbv2") && !shared.NetworkServiceAllowed(a.profile, "elasticloadbalancingv2") && !shared.NetworkServiceAllowed(a.profile, "elasticloadbalancing") {
			return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow the load balancer service"}
		}
		if !validPathLoadBalancer(lb, account, region) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an ELBv2 load balancer ARN in the selected account and region"}
		}
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	response, err := ec2.NewFromConfig(cfg).DescribeNetworkInsightsAnalyses(ctx, &ec2.DescribeNetworkInsightsAnalysesInput{NetworkInsightsAnalysisIds: []string{id}})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "stored Reachability Analyzer analysis", err)
	}
	if len(response.NetworkInsightsAnalyses) == 0 && awsbase.ToString(response.NextToken) == "" {
		return page, shared.DeepNotFound(op.Name, "network insights analysis")
	}
	if len(response.NetworkInsightsAnalyses) != 1 || awsbase.ToString(response.NextToken) != "" {
		return page, shared.InvalidDatabaseResponse(op.Name, "EC2 did not return one exact analysis")
	}
	analysis := response.NetworkInsightsAnalyses[0]
	resultID := awsbase.ToString(analysis.NetworkInsightsAnalysisArn)
	identity, err := arn.Parse(resultID)
	if err != nil || identity.Service != "ec2" || identity.AccountID != account || identity.Region != region ||
		identity.Resource != "network-insights-analysis/"+id || awsbase.ToString(analysis.NetworkInsightsAnalysisId) != id {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "network insights analysis did not match the selected scope"}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resultID, id, "ec2", "AWS::EC2::NetworkInsightsAnalysis", "network", "connectivity_test", region, account)
	row["state"] = string(analysis.Status)
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"configuration_path_found": "unavailable", "current_reachability": "not_collected", "probing_result": "not_applicable"}
	attrs["evidence"] = state
	if analysis.StartDate != nil {
		attrs["analysis_started_at"] = analysis.StartDate.UTC().Format(time.RFC3339Nano)
	}
	if analysis.Status == "succeeded" && analysis.NetworkPathFound != nil {
		attrs["configuration_path_found"] = *analysis.NetworkPathFound
		state["configuration_path_found"] = "collected"
	}
	if analysis.ForwardPathComponents != nil {
		attrs["forward_path_component_count"] = len(analysis.ForwardPathComponents)
		attrs["forward_path"] = awsStoredPathComponents(analysis.ForwardPathComponents, identity)
	}
	if analysis.ReturnPathComponents != nil {
		attrs["return_path_component_count"] = len(analysis.ReturnPathComponents)
		attrs["return_path"] = awsStoredPathComponents(analysis.ReturnPathComponents, identity)
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	if hasLB && !awsPathReferencesLB(attrs, identity, lb) {
		return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "load balancer is outside this analysis path"}
	}
	if hasTable {
		selectors, linked, missingDestination := awsReturnDestinations(analysis.ReturnPathComponents, identity, table)
		if !linked {
			return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "route table is outside the recorded return path"}
		}
		state["current_return_routes"] = "unavailable"
		err := readAWSReturnRoutes(ctx, cfg, req, &page, attrs, state, table, account, selectors)
		if err == nil && missingDestination {
			err = &provider.Error{Code: "missing_network_data", Operation: op.Name, Message: "the analysis omitted one or more return route destinations"}
		}
		if err != nil {
			page.Incomplete = shared.AuditReadIssue(op.Name, resultID, "could not verify current return routes", err)
			state["current_return_routes"] = shared.StorageEvidenceState(page.Incomplete)
		}
	}
	if hasLB {
		if err := readAWSPathLB(ctx, cfg, req, &page, attrs, state, lb); err != nil {
			if page.Incomplete == nil {
				page.Incomplete = shared.AuditReadIssue(op.Name, resultID, "could not verify current load balancer configuration", err)
			}
		}
	}
	return page, nil
}

func awsStoredPathComponents(components []types.PathComponent, scope arn.ARN) []map[string]any {
	rows := make([]map[string]any, 0, len(components))
	for _, component := range components {
		row := map[string]any{}
		for name, object := range map[string]*types.AnalysisComponent{
			"resource_arn": component.Component, "subnet_arn": component.Subnet, "vpc_arn": component.Vpc,
			"listener_arn": component.ElasticLoadBalancerListener, "attached_to_arn": component.AttachedTo,
		} {
			if object == nil {
				continue
			}
			id, err := arn.Parse(awsbase.ToString(object.Arn))
			if err == nil && id.Partition == scope.Partition && id.AccountID == scope.AccountID && id.Region == scope.Region && id.Resource != "" {
				row[name] = awsbase.ToString(object.Arn)
			}
		}
		if len(row) > 0 {
			if component.SequenceNumber != nil {
				row["sequence"] = *component.SequenceNumber
			}
			rows = append(rows, row)
		}
	}
	return rows
}
