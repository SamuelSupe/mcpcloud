package providers

import (
	"context"
	"encoding/json"
	"strings"

	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const alibabaPostgresHBAOperation = "alibaba.rds.evaluate_postgresql_hba"

func alibabaPostgresHBASpec() provider.Operation {
	op := operation(alibabaPostgresHBAOperation, model.ProviderAlibaba, "rds", "Evaluate reported PostgreSQL HBA rules for one explicit source address, database and user", detailParameters("instance_id", "client_ip", "database", "database_user"))
	op.RequestsPerRead = 3
	return operationEvidence(op, "rds:DescribeDBInstanceAttribute rds:DescribePGHbaConfig", "attributes.posture.tls_hba_decision attributes.posture.plaintext_hba_decision attributes.posture.hba_tls_required attributes.evidence")
}

func verifyAlibabaRDSEngine(ctx context.Context, signed alibabaGroupRuleClient, target groupRuleTarget, id string) (string, error) {
	signed.client.EndpointMap = alibabaRDSEndpoints
	signed.client.EndpointType = alirds.GetEndpointType()
	request := alirds.CreateDescribeDBInstanceAttributeRequest()
	request.Scheme, request.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, request.RpcRequest)
	response := alirds.CreateDescribeDBInstanceAttributeResponse()
	if err := signed.client.DoAction(request, response); err != nil {
		return "", signed.apiError(ctx, err)
	}
	items := response.Items.DBInstanceAttribute
	if len(items) != 1 || items[0].DBInstanceId != id || items[0].RegionId != target.region {
		return "", target.invalidResponse("RDS returned a different database or region")
	}
	return strings.ToLower(items[0].Engine), nil
}

func (a *alibabaAdapter) evaluatePostgresHBA(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := alibabaPostgresHBASpec()
	target, id, err := regionalDatabaseSecurityTarget(req, a.profile, a.name, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !databasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	clientIP, database, user, err := postgresHBAInput(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	signed := client.(alibabaGroupRuleClient)
	page.Requests++
	engine, err := verifyAlibabaRDSEngine(ctx, signed, target, id)
	if err != nil {
		return page, err
	}
	if engine != "postgresql" {
		return page, &provider.Error{Code: "capability_unavailable", Operation: op.Name, ResourceID: id, Message: "HBA evaluation applies to RDS for PostgreSQL"}
	}
	request := alirds.CreateDescribePGHbaConfigRequest()
	request.Scheme, request.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, request.RpcRequest)
	response := alirds.CreateDescribePGHbaConfigResponse()
	page.Requests++
	if err := signed.client.DoAction(request, response); err != nil {
		return page, signed.apiError(ctx, err)
	}
	var rules struct {
		RunningHbaItems struct{ HbaItem []postgresHBARecord }
	}
	if response.DBInstanceId != id || json.Unmarshal(response.GetHttpContentBytes(), &rules) != nil || rules.RunningHbaItems.HbaItem == nil {
		return page, target.invalidResponse("RDS did not return the running HBA rules for the selected database")
	}
	row := newDeepDetailRow(a.Provider(), a.name, id, id, "rds", "ACS::RDS::DBInstance", "database", "database", target.region, target.account)
	applyPostgresHBAEvidence(row, rules.RunningHbaItems.HbaItem, clientIP, database, user)
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
