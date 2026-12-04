package providers

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const alibabaACKAuditOperation = "alibaba.cs.get_cluster_audit_project"

func alibabaACKAuditSpec() provider.Operation {
	op := operation(alibabaACKAuditOperation, model.ProviderAlibaba, "cs", "Read the API server audit switch and SLS destination for one ACK cluster", detailParameters("cluster_id"))
	op.RequestsPerRead = 3
	return operationEvidence(op, "sts:GetCallerIdentity cs:DescribeClusterDetail cs:GetClusterAuditProject",
		"attributes.posture.audit_enabled attributes.posture.audit_sls_project attributes.evidence.audit_configuration attributes.evidence.delivery_status")
}

func (a *alibabaAdapter) readACKAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := alibabaACKAuditSpec()
	if req.Operation == provider.AlibabaACKControlPlaneOperation {
		op = alibabaControlPlaneOperation()
	}
	if err := validateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	services := a.profile.Services
	if len(services) != 0 && !stringIn(services, "*") && !stringIn(services, "cs") && !stringIn(services, "kubernetes") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow cs or kubernetes"}
	}
	id, _ := nativeLiteral(req.Params, "cluster_id")
	if !cloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact ACK cluster ID"}
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	target := groupRuleTarget{account: account, region: region, op: op.Name, cloud: a.Provider()}
	page := provider.Page{Requests: 1}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return page, err
	}
	signed := client.(alibabaGroupRuleClient)
	detail := cs.CreateDescribeClusterDetailRequest()
	detail.ClusterId, detail.Scheme, detail.Domain = id, "https", "cs."+region+".aliyuncs.com"
	setAlibabaROATimeout(ctx, detail.SetReadTimeout, detail.SetConnectTimeout)
	response := cs.CreateDescribeClusterDetailResponse()
	page.Requests++
	if err := signed.client.DoAction(detail, response); err != nil {
		return page, signed.apiError(ctx, err)
	}
	var cluster alibabaACKDetailResponse
	if json.Unmarshal(response.GetHttpContentBytes(), &cluster) != nil || cluster.ClusterID != id || cluster.RegionID != region {
		return page, target.invalidResponse("ACK did not confirm the requested cluster and region")
	}
	row := a.alibabaACKDetailRow(cluster, account, region)
	page.Rows, page.Scanned = []map[string]any{row}, 1
	auditBatchEvidence(row)
	e := newControlPlaneEvidence(ctx, req, id, &page)
	if err := readACKAuditConfig(e, signed); err != nil {
		e.fail("audit_configuration", err)
		e.state["audit_enabled"] = e.state["audit_configuration"]
	}
	if req.Operation == provider.AlibabaACKControlPlaneOperation {
		collectACKKey(e, signed, cluster.MetaData)
		if err := collectACKEndpointAccess(e, signed, cluster); err != nil {
			e.fail("control_plane_endpoint_access", err)
		}
	}
	return page, nil
}

func readACKAuditConfig(e controlPlaneEvidence, signed alibabaGroupRuleClient) error {
	if err := e.available(1); err != nil {
		return err
	}
	read := requests.NewCommonRequest()
	read.Method, read.Scheme, read.Domain = "GET", "https", "cs."+signed.target.region+".aliyuncs.com"
	read.Product, read.Version, read.ApiName = "CS", "2015-12-15", "GetClusterAuditProject"
	read.ServiceCode, read.EndpointType = "cs", "regional"
	read.PathPattern = "/clusters/" + e.id + "/audit"
	setAlibabaROATimeout(e.ctx, read.SetReadTimeout, read.SetConnectTimeout)
	e.page.Requests++
	audit, err := signed.client.ProcessCommonRequest(read)
	if err != nil {
		return signed.apiError(e.ctx, err)
	}
	var data struct {
		Enabled *bool  `json:"audit_enabled"`
		Project string `json:"sls_project_name"`
	}
	if audit == nil || audit.BaseResponse == nil || json.Unmarshal(audit.GetHttpContentBytes(), &data) != nil || data.Enabled == nil {
		return signed.target.invalidResponse("ACK did not return the audit switch")
	}
	setPostureBool(e.row, "audit_enabled", data.Enabled)
	if project := strings.TrimSpace(data.Project); cloudRegionPattern.MatchString(project) {
		setPosture(e.row, "audit_sls_project", project)
	}
	e.state["audit_configuration"], e.state["audit_enabled"] = "collected", "collected"
	return nil
}
