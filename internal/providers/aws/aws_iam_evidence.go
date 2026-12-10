package aws

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/url"
	"strings"
	"time"
)

const awsCredentialReportOperation = "aws.iam.get_credential_report"

const awsRoleTrustOperation = provider.AWSRoleTrustOperation

func awsIAMEvidenceOperations() []provider.Operation {
	report := shared.Operation(awsCredentialReportOperation, model.ProviderAWS, "iam", "Read the existing IAM credential report without generating a new report. Returns the entire report", map[string]any{})
	report.RequestsPerRead = 2
	trust := shared.Operation(awsRoleTrustOperation, model.ProviderAWS, "iam", "Read trust statements for one role", shared.DetailParameters("role_name"))
	trust.RequestsPerRead = 2
	return []provider.Operation{
		shared.OperationEvidence(report, "iam:GetCredentialReport", "attributes.report_generated_at attributes.credentials.mfa_active attributes.credentials.password_enabled attributes.credentials.password_last_used attributes.credentials.access_key_1_active attributes.credentials.access_key_1_last_rotated attributes.credentials.access_key_1_last_used_date attributes.credentials.access_key_2_active attributes.credentials.access_key_2_last_rotated attributes.credentials.access_key_2_last_used_date"),
		shared.OperationEvidence(trust, "iam:GetRole", "attributes.trust_statements"),
		awsIAMSimulationSpec(),
	}
}

func (a *awsAdapter) readIAMEvidence(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if services := a.profile.Services; len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "iam") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow iam"}
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "IAM evidence operation returns one response"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "IAM evidence requires account verification and one IAM request"}
	}
	var roleName string
	if op.Name == awsRoleTrustOperation {
		var err error
		roleName, err = shared.NativeLiteral(req.Params, "role_name")
		if err != nil || roleName == "" || strings.ContainsAny(roleName, "/\\%?#") {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "role_name must identify one role by name"}
		}
	}
	account, _, cfg, page, err := a.awsVerifiedSession(ctx, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	page.Requests++
	client := iam.NewFromConfig(cfg)
	if op.Name == awsRoleTrustOperation {
		out, err := client.GetRole(ctx, &iam.GetRoleInput{RoleName: &roleName})
		if err != nil {
			return page, awsReadError(ctx, op.Name, "IAM role trust", err)
		}
		if out.Role == nil || awsbase.ToString(out.Role.RoleName) != roleName {
			return page, shared.InvalidDatabaseResponse(op.Name, "IAM did not return the requested role")
		}
		roleID := awsbase.ToString(out.Role.Arn)
		identity, err := arn.Parse(roleID)
		if err != nil || identity.Service != "iam" || identity.AccountID != account || !strings.HasPrefix(identity.Resource, "role/") || shared.LastName(identity.Resource) != roleName {
			return page, shared.InvalidDatabaseResponse(op.Name, "IAM returned a role outside the verified account")
		}
		document := awsbase.ToString(out.Role.AssumeRolePolicyDocument)
		if !strings.HasPrefix(strings.TrimSpace(document), "{") {
			document, err = url.PathUnescape(document)
			if err != nil {
				return page, shared.InvalidDatabaseResponse(op.Name, "IAM returned an invalid encoded trust policy")
			}
		}
		statements, err := awsTrustStatements(document)
		if err != nil {
			return page, err
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, roleID, roleName, "iam", "AWS::IAM::Role", "iam", "role", "global", account)
		row["attributes"].(map[string]any)["trust_statements"] = statements
		page.Rows, page.Scanned = []map[string]any{row}, 1
		return page, nil
	}
	output, err := client.GetCredentialReport(ctx, &iam.GetCredentialReportInput{})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "existing IAM credential report", err)
	}
	if output.GeneratedTime == nil || len(output.Content) == 0 || len(output.Content) > 8<<20 || output.ReportFormat != "text/csv" {
		return page, shared.InvalidDatabaseResponse(op.Name, "IAM returned an incomplete credential report")
	}
	rows, err := a.credentialReportRows(output.Content, *output.GeneratedTime, account)
	if err != nil {
		return page, err
	}
	page.Rows, page.Scanned = rows, len(rows)
	return page, nil
}

func (a *awsAdapter) credentialReportRows(content []byte, generated time.Time, account string) ([]map[string]any, error) {
	records, err := csv.NewReader(bytes.NewReader(content)).ReadAll()
	if err != nil || len(records) < 1 {
		return nil, shared.InvalidDatabaseResponse(awsCredentialReportOperation, "IAM returned an invalid CSV credential report")
	}
	columns := map[string]int{}
	for i, column := range records[0] {
		columns[column] = i
	}
	for _, key := range []string{"arn", "user", "mfa_active", "access_key_1_active", "access_key_2_active"} {
		if _, ok := columns[key]; !ok {
			return nil, shared.InvalidDatabaseResponse(awsCredentialReportOperation, "IAM credential report omitted required columns")
		}
	}
	rows := make([]map[string]any, 0, len(records)-1)
	for _, record := range records[1:] {
		get := func(key string) string {
			if index, ok := columns[key]; ok {
				return record[index]
			}
			return ""
		}
		id := get("arn")
		identity, err := arn.Parse(id)
		if err != nil || identity.Service != "iam" || identity.AccountID != account || (identity.Resource != "root" && !strings.HasPrefix(identity.Resource, "user/")) {
			return nil, shared.InvalidDatabaseResponse(awsCredentialReportOperation, "IAM credential report returned an identity outside the verified account")
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, id, get("user"), "iam", "AWS::IAM::User", "iam", "user", "global", account)
		attrs := row["attributes"].(map[string]any)
		attrs["report_generated_at"] = generated.UTC().Format(time.RFC3339Nano)
		credentials := map[string]any{}
		for _, key := range []string{"mfa_active", "password_enabled", "access_key_1_active", "access_key_2_active"} {
			switch value := get(key); value {
			case "true", "false":
				credentials[key] = value == "true"
			}
		}
		for _, key := range []string{"password_last_used", "access_key_1_last_rotated", "access_key_2_last_rotated", "access_key_1_last_used_date", "access_key_2_last_used_date"} {
			if value, err := time.Parse(time.RFC3339, get(key)); err == nil {
				credentials[key] = value.UTC().Format(time.RFC3339Nano)
			}
		}
		attrs["credentials"] = credentials
		rows = append(rows, row)
	}
	return rows, nil
}

func awsTrustStatements(document string) ([]map[string]any, error) {
	var policy struct{ Statement json.RawMessage }
	var statements []map[string]any
	if json.Unmarshal([]byte(document), &policy) != nil || len(policy.Statement) == 0 {
		return nil, shared.InvalidDatabaseResponse(awsRoleTrustOperation, "IAM returned an invalid trust document")
	}
	if policy.Statement[0] == '{' {
		statements = append(statements, map[string]any{})
		if json.Unmarshal(policy.Statement, &statements[0]) != nil {
			return nil, shared.InvalidDatabaseResponse(awsRoleTrustOperation, "IAM returned an invalid trust statement")
		}
	} else if json.Unmarshal(policy.Statement, &statements) != nil || statements == nil {
		return nil, shared.InvalidDatabaseResponse(awsRoleTrustOperation, "IAM returned invalid trust statements")
	}
	rows := make([]map[string]any, 0, len(statements))
	for _, statement := range statements {
		projected := map[string]any{}
		for _, key := range []string{"Effect", "Action", "NotAction", "Principal", "NotPrincipal"} {
			if value, ok := statement[key]; ok {
				projected[key] = value
			}
		}
		if conditions, ok := statement["Condition"].(map[string]any); ok {
			keys := make([]string, 0, len(conditions))
			for _, value := range conditions {
				if entries, ok := value.(map[string]any); ok {
					for key := range entries {
						keys = append(keys, key)
					}
				}
			}
			projected["ConditionKeys"] = shared.UniqueText(keys, 100)
		}
		rows = append(rows, projected)
	}
	return rows, nil
}
