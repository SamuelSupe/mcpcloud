package alibaba

import (
	"context"
	"encoding/json"
	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

const alibabaPostgresHBAOperation = "alibaba.rds.evaluate_postgresql_hba"

func alibabaPostgresHBASpec() provider.Operation {
	op := shared.Operation(alibabaPostgresHBAOperation, model.ProviderAlibaba, "rds", "Evaluate reported PostgreSQL HBA rules for one explicit source address, database and user", shared.DetailParameters("instance_id", "client_ip", "database", "database_user"))
	op.RequestsPerRead = 3
	return shared.OperationEvidence(op, "rds:DescribeDBInstanceAttribute rds:DescribePGHbaConfig", "attributes.posture.tls_hba_decision attributes.posture.plaintext_hba_decision attributes.posture.hba_tls_required attributes.evidence")
}

func verifyAlibabaRDSEngine(ctx context.Context, signed alibabaGroupRuleClient, target shared.GroupRuleTarget, id string) (string, error) {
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
	if len(items) != 1 || items[0].DBInstanceId != id || items[0].RegionId != target.Region {
		return "", target.InvalidResponse("RDS returned a different database or region")
	}
	return strings.ToLower(items[0].Engine), nil
}

func (a *alibabaAdapter) evaluatePostgresHBA(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := alibabaPostgresHBASpec()
	target, id, err := shared.RegionalDatabaseSecurityTarget(req, a.profile, a.name, op)
	if err != nil {
		return provider.Page{}, err
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	clientIP, database, user, err := shared.PostgresHBAInput(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	client, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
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
		RunningHbaItems struct{ HbaItem []shared.PostgresHBARecord }
	}
	if response.DBInstanceId != id || json.Unmarshal(response.GetHttpContentBytes(), &rules) != nil || rules.RunningHbaItems.HbaItem == nil {
		return page, target.InvalidResponse("RDS did not return the running HBA rules for the selected database")
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "rds", "ACS::RDS::DBInstance", "database", "database", target.Region, target.Account)
	shared.ApplyPostgresHBAEvidence(row, rules.RunningHbaItems.HbaItem, clientIP, database, user)
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
