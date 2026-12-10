package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *awsAdapter) readRDSTLSParameters(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.AwsRDSTLSOperationSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	name, err := shared.AwsDirectIdentifier(req, "db_parameter_group_name")
	if err != nil {
		return provider.Page{}, err
	}
	if !shared.CloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "a DB parameter group name is required"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "RDS parameter reads require two requests"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := shared.NetworkRuleCursor{Profile: a.name, Scope: account + "/" + name, Region: region, Operation: op.Name}
	marker, err := cursor.Decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	response, err := rds.NewFromConfig(cfg).DescribeDBParameters(ctx, &rds.DescribeDBParametersInput{DBParameterGroupName: &name, MaxRecords: awsbase.Int32(int32(max(20, min(req.Limit, 100)))), Marker: awsOptionalString(marker)})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "RDS parameter group", err)
	}
	for _, parameter := range response.Parameters {
		setting := awsbase.ToString(parameter.ParameterName)
		if setting != "rds.force_ssl" && setting != "require_secure_transport" {
			continue
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, name+"/"+setting, setting, "rds", "AWS::RDS::DBParameterGroup", "database", "database", region, account)
		row["attributes"].(map[string]any)["parameter_group"] = name
		row["attributes"].(map[string]any)["parameter_source"] = awsbase.ToString(parameter.Source)
		shared.SetPostureBool(row, "transport_encryption_configured_required", shared.TlsParameter(awsbase.ToString(parameter.ParameterValue)))
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(response.Parameters)
	page.NextToken = cursor.Encode(awsbase.ToString(response.Marker))
	return page, nil
}
