package huawei

import (
	"context"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	rdsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

const huaweiRDSTLSOperation = "huawei.rds.get_tls_parameter_evidence"

type huaweiRDSConfigurationResponse struct {
	Engine         string                         `json:"datastore_name"`
	Parameters     *[]huaweiRDSConfigurationParam `json:"configuration_parameters"`
	HttpStatusCode int                            `json:"-"`
}

type huaweiRDSConfigurationParam struct {
	Name            string `json:"name"`
	Value           string `json:"value"`
	RestartRequired *bool  `json:"restart_required"`
}

func huaweiRDSTLSSpec() provider.Operation {
	op := shared.Operation(huaweiRDSTLSOperation, model.ProviderHuawei, "rds", "Read TLS-related settings returned by one RDS instance configuration and its matching change history", shared.DetailParameters("project_id", "instance_id"))
	op.CollectsProviderPages = true
	return shared.OperationEvidence(op, "rds:instance:getParameter rds:param:listInstanceParamHistories", "attributes.posture.transport_encryption_configured_required attributes.posture.transport_encryption_configured_enabled attributes.posture.tls_parameter_change_requires_restart attributes.posture.tls_parameter_apply_status attributes.posture.tls_parameter_applied_at attributes.engine attributes.evidence")
}

func (a *huaweiAdapter) readRDSTLSParameters(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := huaweiRDSTLSSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one RDS configuration returns one row"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow database or rds"}
	}
	project, _ := shared.NativeIdentifier(req.Params, "project_id")
	id, _ := shared.NativeIdentifier(req.Params, "instance_id")
	if !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact RDS instance ID"}
	}
	client, regionID, err := a.openScopedRDS(ctx, req.Region, project, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	definition := rds.GenReqDefForShowInstanceConfiguration()
	definition.Response = new(huaweiRDSConfigurationResponse)
	raw, err := client.HcClient.Sync(&rdsmodel.ShowInstanceConfigurationRequest{InstanceId: id}, definition)
	page := provider.Page{Requests: 1}
	if err != nil {
		return page, huaweiScopedReadError(ctx, op.Name, "RDS instance configuration", err)
	}
	response := raw.(*huaweiRDSConfigurationResponse)
	if response.Engine == "" || response.Parameters == nil {
		return page, shared.InvalidDatabaseResponse(op.Name, "Huawei RDS omitted the engine or configuration parameters")
	}
	engine := strings.ToLower(response.Engine)
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, op.Service, "rds.instances", "database", "database", regionID, project)
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"transport_encryption_required": "not_collected"}
	attrs["engine"], attrs["evidence"] = engine, state
	field, parameter := "", ""
	switch engine {
	case "mysql", "mariadb":
		field, parameter = "transport_encryption_configured_required", "require_secure_transport"
	case "postgresql":
		field, parameter = "transport_encryption_configured_enabled", "ssl"
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	if parameter == "" {
		return page, nil
	}
	state[field], state["tls_parameter_apply_status"] = "unavailable", "unavailable"
	var setting *huaweiRDSConfigurationParam
	for _, candidate := range *response.Parameters {
		if candidate.Name != parameter {
			continue
		}
		if setting != nil {
			return provider.Page{Requests: page.Requests}, shared.InvalidDatabaseResponse(op.Name, "Huawei RDS returned duplicate TLS parameters")
		}
		setting = &candidate
	}
	if setting == nil {
		return page, nil
	}
	value := shared.TlsParameter(setting.Value)
	if value == nil {
		return page, nil
	}
	shared.SetPostureBool(row, field, value)
	shared.SetPostureBool(row, "tls_parameter_change_requires_restart", setting.RestartRequired)
	state[field] = "collected"
	if engine == "mariadb" {
		return page, nil
	}
	status, appliedAt, err := huaweiTLSApplyStatus(ctx, client, &page, req, id, parameter, *value)
	if err != nil {
		page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not verify TLS parameter change history", err)
		state["tls_parameter_apply_status"] = shared.StorageEvidenceState(page.Incomplete)
	} else if status != "" {
		shared.SetPosture(row, "tls_parameter_apply_status", status)
		state["tls_parameter_apply_status"] = "collected"
		if appliedAt != "" {
			shared.SetPosture(row, "tls_parameter_applied_at", appliedAt)
		}
	}
	return page, nil
}

func (a *huaweiAdapter) openScopedRDS(ctx context.Context, requestedRegion, project, op string) (*rds.RdsClient, string, error) {
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, project, op, "project_id")
	if err != nil {
		return nil, "", err
	}
	regionID, err := shared.ExactDetailRegion(requestedRegion, a.profile.Regions, op)
	if err != nil {
		return nil, "", err
	}
	region, err := rdsregion.SafeValueOf(regionID)
	if err != nil {
		return nil, "", &provider.Error{Code: "invalid_region", Operation: op, Message: "Huawei RDS does not recognize this region"}
	}
	credentials, err := a.huaweiBasicCredential(op, project)
	if err != nil {
		return nil, "", err
	}
	cfg := huaweiHTTPConfig(ctx)
	cfg.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	client, err := rds.RdsClientBuilder().WithRegion(region).WithCredential(credentials).WithHttpConfig(cfg).SafeBuild()
	if err != nil {
		return nil, "", huaweiScopedReadError(ctx, op, "RDS instance", err)
	}
	return rds.NewRdsClient(client), regionID, nil
}
