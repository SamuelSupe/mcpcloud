package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	"net"
	"net/netip"
	"strings"
)

const huaweiPostgresHBAOperation = "huawei.rds.evaluate_postgresql_hba"

// Preserve absent priority. The SDK's value-only priority would treat omission as highest precedence.
type huaweiHBARecord struct {
	Priority                            *int
	Type, Database, User, Address, Mask string
	Method                              string
}

func huaweiPostgresHBASpec() provider.Operation {
	op := shared.Operation(huaweiPostgresHBAOperation, model.ProviderHuawei, "rds", "Evaluate the configured PostgreSQL HBA rules for one source address, database and user", shared.DetailParameters("project_id", "instance_id", "client_ip", "database", "database_user"))
	op.RequestsPerRead = 2
	return shared.OperationEvidence(op, "rds:instance:list", "attributes.engine attributes.posture.tls_hba_decision attributes.posture.plaintext_hba_decision attributes.posture.hba_tls_required attributes.posture.hba_configuration_apply_status attributes.evidence")
}

func (a *huaweiAdapter) evaluatePostgresHBA(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := huaweiPostgresHBASpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "HBA evaluation returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "HBA evaluation requires two RDS reads"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	project, _ := shared.NativeIdentifier(req.Params, "project_id")
	id, _ := shared.NativeIdentifier(req.Params, "instance_id")
	if !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact RDS instance ID"}
	}
	clientIP, database, user, err := shared.PostgresHBAInput(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	client, region, err := a.openScopedRDS(ctx, req.Region, project, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	limit := int32(1)
	instance, err := client.ListInstances(&rdsmodel.ListInstancesRequest{Id: &id, Limit: &limit})
	if err != nil {
		return page, huaweiScopedReadError(ctx, op.Name, "RDS instance", err)
	}
	if instance == nil || instance.Instances == nil || len(*instance.Instances) != 1 || (*instance.Instances)[0].Id != id {
		return page, shared.DeepNotFound(op.Name, "RDS instance")
	}
	datastore := (*instance.Instances)[0].Datastore
	if datastore == nil {
		return page, shared.InvalidDatabaseResponse(op.Name, "Huawei RDS omitted the instance engine")
	}
	if !strings.EqualFold(datastore.Type.Value(), "postgresql") {
		return page, &provider.Error{Code: "capability_unavailable", Operation: op.Name, ResourceID: id, Message: "HBA evaluation applies to RDS for PostgreSQL"}
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, op.Service, "rds.instances", "database", "database", region, project)
	attrs := row["attributes"].(map[string]any)
	attrs["engine"] = "postgresql"
	page.Rows, page.Scanned = []map[string]any{row}, 1

	type huaweiHBAResponse struct {
		Body           *[]huaweiHBARecord
		HttpStatusCode int
	}
	definition := rds.GenReqDefForListPostgresqlHbaInfo()
	definition.Response = new(huaweiHBAResponse)
	page.Requests++
	raw, err := client.HcClient.Sync(&rdsmodel.ListPostgresqlHbaInfoRequest{InstanceId: id}, definition)
	fail := func(err error) (provider.Page, error) {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not collect the RDS HBA configuration", err)
		attrs["evidence"] = map[string]any{"hba_configuration": shared.StorageEvidenceState(page.Incomplete), "hba_runtime": "not_collected"}
		return page, nil
	}
	if err != nil {
		return fail(huaweiScopedReadError(ctx, op.Name, "RDS HBA configuration", err))
	}
	response := raw.(*huaweiHBAResponse)
	if response.Body == nil {
		return fail(shared.InvalidDatabaseResponse(op.Name, "Huawei RDS omitted the HBA configuration"))
	}
	rules := make([]shared.PostgresHBARecord, 0, len(*response.Body))
	for _, item := range *response.Body {
		rule := shared.PostgresHBARecord{PriorityID: item.Priority, Type: item.Type, Database: item.Database, User: item.User, Address: item.Address, Mask: item.Mask, Method: item.Method}
		if ip, err := netip.ParseAddr(rule.Address); err == nil && rule.Mask != "" {
			if mask, err := netip.ParseAddr(rule.Mask); err == nil && mask.BitLen() == ip.BitLen() {
				ones, bits := net.IPMask(mask.AsSlice()).Size()
				if bits == ip.BitLen() {
					rule.Address, rule.Mask = netip.PrefixFrom(ip, ones).String(), ""
				}
			}
		}
		rules = append(rules, rule)
	}
	shared.ApplyPostgresHBAEvidence(row, rules, clientIP, database, user)
	state := attrs["evidence"].(map[string]any)
	state["hba_configuration"], state["hba_runtime"], state["hba_configuration_apply_status"] = "collected", "not_collected", "unavailable"
	status, err := huaweiHBAApplyStatus(ctx, client, &page, req, id, *response.Body)
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not verify the HBA configuration change history", err)
		state["hba_configuration_apply_status"] = shared.StorageEvidenceState(page.Incomplete)
	} else if status != "" {
		shared.SetPosture(row, "hba_configuration_apply_status", status)
		state["hba_configuration_apply_status"] = "collected"
	}
	return page, nil
}
