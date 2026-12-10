package alibaba

import (
	"context"
	"encoding/json"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

const alibabaACKAuditOperation = "alibaba.cs.get_cluster_audit_project"

func alibabaACKAuditSpec() provider.Operation {
	op := shared.Operation(alibabaACKAuditOperation, model.ProviderAlibaba, "cs", "Read the API server audit switch and SLS destination for one ACK cluster", shared.DetailParameters("cluster_id"))
	op.RequestsPerRead = 3
	return shared.OperationEvidence(op, "sts:GetCallerIdentity cs:DescribeClusterDetail cs:GetClusterAuditProject",
		"attributes.posture.audit_enabled attributes.posture.audit_sls_project attributes.evidence.audit_configuration attributes.evidence.delivery_status")
}

func (a *alibabaAdapter) readACKAudit(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := alibabaACKAuditSpec()
	if req.Operation == provider.AlibabaACKControlPlaneOperation {
		op = alibabaControlPlaneOperation()
	}
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	services := a.profile.Services
	if len(services) != 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "cs") && !shared.StringIn(services, "kubernetes") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow cs or kubernetes"}
	}
	id, _ := shared.NativeLiteral(req.Params, "cluster_id")
	if !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact ACK cluster ID"}
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	target := shared.GroupRuleTarget{Account: account, Region: region, Op: op.Name, Cloud: a.Provider()}
	page := provider.Page{Requests: 1}
	client, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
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
		return page, target.InvalidResponse("ACK did not confirm the requested cluster and region")
	}
	row := a.alibabaACKDetailRow(cluster, account, region)
	page.Rows, page.Scanned = []map[string]any{row}, 1
	shared.AuditBatchEvidence(row)
	e := shared.NewControlPlaneEvidence(ctx, req, id, &page)
	if err := readACKAuditConfig(e, signed); err != nil {
		e.Fail("audit_configuration", err)
		e.State["audit_enabled"] = e.State["audit_configuration"]
	}
	if req.Operation == provider.AlibabaACKControlPlaneOperation {
		collectACKKey(e, signed, cluster.MetaData)
		if err := collectACKEndpointAccess(e, signed, cluster); err != nil {
			e.Fail("control_plane_endpoint_access", err)
		}
	}
	return page, nil
}

func readACKAuditConfig(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient) error {
	if err := e.Available(1); err != nil {
		return err
	}
	read := requests.NewCommonRequest()
	read.Method, read.Scheme, read.Domain = "GET", "https", "cs."+signed.target.Region+".aliyuncs.com"
	read.Product, read.Version, read.ApiName = "CS", "2015-12-15", "GetClusterAuditProject"
	read.ServiceCode, read.EndpointType = "cs", "regional"
	read.PathPattern = "/clusters/" + e.Id + "/audit"
	setAlibabaROATimeout(e.Ctx, read.SetReadTimeout, read.SetConnectTimeout)
	e.Page.Requests++
	audit, err := signed.client.ProcessCommonRequest(read)
	if err != nil {
		return signed.apiError(e.Ctx, err)
	}
	var data struct {
		Enabled *bool  `json:"audit_enabled"`
		Project string `json:"sls_project_name"`
	}
	if audit == nil || audit.BaseResponse == nil || json.Unmarshal(audit.GetHttpContentBytes(), &data) != nil || data.Enabled == nil {
		return signed.target.InvalidResponse("ACK did not return the audit switch")
	}
	shared.SetPostureBool(e.Row, "audit_enabled", data.Enabled)
	if project := strings.TrimSpace(data.Project); shared.CloudRegionPattern.MatchString(project) {
		shared.SetPosture(e.Row, "audit_sls_project", project)
	}
	e.State["audit_configuration"], e.State["audit_enabled"] = "collected", "collected"
	return nil
}
