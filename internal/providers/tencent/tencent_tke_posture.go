package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"net/netip"
	"strings"
)

func tencentTKEEndpointOperation() provider.Operation {
	op := shared.Operation(provider.TencentTKEEndpointStatusOperation, model.ProviderTencent, "tke", "Read endpoint, audit and KMS encryption evidence for one TKE cluster", shared.DetailParameters("cluster_id"))
	op.RequestsPerRead = 9
	return shared.OperationEvidence(op, "sts:GetCallerIdentity tke:DescribeClusterEndpointStatus tke:DescribeClusterEndpoints tke:DescribeLogSwitches tke:DescribeEncryptionStatus tke:DescribeAddon tke:DescribeAddonValues kms:DescribeKey", "attributes.posture.public_endpoint_status attributes.posture.private_endpoint_status attributes.posture.public_endpoint_enabled attributes.posture.private_endpoint_enabled attributes.posture.authorized_source_cidrs attributes.posture.audit_enabled attributes.posture.audit_configuration_status attributes.posture.audit_log_topic_region attributes.posture.secrets_encryption_key_manager attributes.posture.secrets_kms_encryption_enabled attributes.posture.secrets_kms_encryption_status attributes.related.security_group_ids attributes.related.subnet_ids attributes.related.audit_logset_ids attributes.related.audit_log_topic_ids attributes.evidence")
}

func (a *tencentAdapter) readTKEEndpointPosture(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := tencentTKEEndpointOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if services := a.profile.Services; len(services) > 0 && !shared.StringIn(services, "*") && !shared.StringIn(services, "kubernetes") && !shared.StringIn(services, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow kubernetes or tke"}
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "TKE endpoint status is a single-resource read"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < 3 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "TKE endpoint status requires caller verification and two endpoint reads"}
	}
	id, err := shared.NativeIdentifier(req.Params, "cluster_id")
	if err != nil || !shared.CloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "cluster_id must identify one TKE cluster"}
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.credential()
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op.Name)
	}
	identityClient, err := a.openGroupRules(ctx, shared.GroupRuleTarget{Profile: a.name, Account: account, Region: region, Op: op.Name, Cloud: a.Provider()})
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	actual, err := identityClient.Identity(ctx)
	if err != nil {
		return page, err
	}
	if actual != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "Tencent caller account does not match the configured account"}
	}
	client := newTencentTKEDetailClient(cfg, region)
	verified := identityClient.(tencentGroupRuleClient)
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, id, "tke", "QCS::TKE::Cluster", "kubernetes", "cluster", region, account)
	evidence := map[string]any{}
	row["attributes"].(map[string]any)["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	for _, endpoint := range []struct {
		name   string
		public bool
	}{{"public_endpoint", true}, {"private_endpoint", false}} {
		if ctx.Err() != nil {
			return page, ctx.Err()
		}
		page.Requests++
		status, err := readTKEEndpointStatus(ctx, client, op.Name, id, endpoint.public)
		if err != nil {
			issue := &provider.Error{Code: "tke_endpoint_unavailable", Operation: op.Name, ResourceID: id, Message: "could not read the TKE endpoint"}
			var upstream *provider.Error
			if errors.As(err, &upstream) {
				issue.Retryable = upstream.Retryable
				if shared.ContainsAny(strings.ToLower(upstream.Code), "unauthorized", "permission", "accessdenied", "forbidden") {
					issue.Code = "permission_denied"
				}
			}
			evidence[endpoint.name+"_status"] = shared.StorageEvidenceState(issue)
			evidence[endpoint.name+"_enabled"] = evidence[endpoint.name+"_status"]
			if page.Incomplete == nil {
				page.Incomplete = issue
			}
			continue
		}
		shared.SetPosture(row, endpoint.name+"_status", status)
		switch status {
		case "Created":
			shared.SetPosture(row, endpoint.name+"_enabled", true)
		case "NotFound":
			shared.SetPosture(row, endpoint.name+"_enabled", false)
		}
	}
	if req.RequestBudget == 3 {
		evidence["authorized_source_cidrs"] = "not_collected"
	} else {
		page.Requests++
		issue := collectTKEEndpointAccess(ctx, verified, client, id, row, evidence)
		if page.Incomplete == nil {
			page.Incomplete = issue
		}
	}
	evidence["audit_enabled"], evidence["delivery_status"] = "not_collected", "not_collected"
	evidence["secrets_kms_encryption_enabled"], evidence["secrets_kms_encryption_status"] = "not_collected", "not_collected"
	for _, collect := range []func(context.Context, tencentGroupRuleClient, tencentDetailSender, string, map[string]any, map[string]any) *provider.Error{collectTKEAudit, collectTKEEncryption} {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			if page.Incomplete == nil {
				page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, ResourceID: id, Message: "request budget prevented complete TKE control plane evidence"}
			}
			break
		}
		if err := ctx.Err(); err != nil {
			if page.Incomplete == nil {
				page.Incomplete = shared.AuditReadIssue(op.Name, id, "TKE control plane evidence collection was interrupted", err)
			}
			break
		}
		page.Requests++
		issue := collect(ctx, verified, client, id, row, evidence)
		if page.Incomplete == nil {
			page.Incomplete = issue
		}
	}
	const manager = "secrets_encryption_key_manager"
	evidence[manager] = evidence["secrets_kms_encryption_enabled"]
	if posture, _ := row["attributes"].(map[string]any)["posture"].(map[string]any); posture["secrets_kms_encryption_enabled"] == true {
		evidence[manager] = "unavailable"
		e := shared.NewControlPlaneEvidence(ctx, req, id, &page)
		if err := a.collectTKEKey(e, verified, client, cfg); err != nil {
			e.Fail(manager, err)
		}
	} else if posture["secrets_kms_encryption_enabled"] == false {
		evidence[manager] = "not_applicable"
	}
	return page, nil
}

func collectTKEEndpointAccess(ctx context.Context, verified tencentGroupRuleClient, client tencentDetailSender, id string, row, evidence map[string]any) *provider.Error {
	const aclField = "authorized_source_cidrs"
	evidence[aclField] = "unavailable"
	var access struct {
		ClusterExternalACL      *[]string
		SecurityGroup           string
		IntranetSecurityGroup   string
		ClusterIntranetSubnetId string
	}
	if err := verified.send(ctx, client, "tke", "2018-05-25", "DescribeClusterEndpoints", map[string]any{"ClusterId": id}, &access); err != nil {
		issue := shared.AuditReadIssue(verified.target.Op, id, "could not collect TKE endpoint access configuration", err)
		evidence[aclField] = shared.StorageEvidenceState(issue)
		evidence["related"] = map[string]any{"security_group_ids": shared.StorageEvidenceState(issue), "subnet_ids": shared.StorageEvidenceState(issue)}
		return issue
	}
	if access.SecurityGroup != "" || access.IntranetSecurityGroup != "" {
		shared.SetRelated(row, "security_group_ids", []string{access.SecurityGroup, access.IntranetSecurityGroup})
	}
	if access.ClusterIntranetSubnetId != "" {
		shared.SetRelated(row, "subnet_ids", []string{access.ClusterIntranetSubnetId})
	}
	if access.ClusterExternalACL != nil {
		cidrs := make([]string, 0, len(*access.ClusterExternalACL))
		for _, value := range *access.ClusterExternalACL {
			cidr, err := netip.ParsePrefix(value)
			if err != nil {
				address, err := netip.ParseAddr(value)
				if err != nil || address.Zone() != "" {
					return &provider.Error{Code: "invalid_provider_response", Operation: verified.target.Op, ResourceID: id, Message: "TKE returned an unrecognized endpoint ACL entry"}
				}
				cidr = netip.PrefixFrom(address, address.BitLen())
			}
			cidrs = append(cidrs, cidr.Masked().String())
		}
		shared.SetPosture(row, aclField, cidrs)
		evidence[aclField] = "collected"
	}
	return nil
}

func collectTKEAudit(ctx context.Context, verified tencentGroupRuleClient, client tencentDetailSender, id string, row, evidence map[string]any) *provider.Error {
	type auditSwitch struct {
		Enable                         *bool
		ErrorMsg, Status               string
		LogsetId, TopicId, TopicRegion string
	}
	var response struct {
		SwitchSet []struct {
			ClusterId string
			Audit     *auditSwitch
		}
	}
	fail := func(err error) *provider.Error {
		issue := shared.AuditReadIssue(verified.target.Op, id, "could not collect the TKE control plane audit switch", err)
		evidence["audit_enabled"] = shared.StorageEvidenceState(issue)
		return issue
	}
	params := map[string]any{"ClusterIds": []string{id}, "ClusterType": "tke"}
	if err := verified.send(ctx, client, "tke", "2018-05-25", "DescribeLogSwitches", params, &response); err != nil {
		return fail(err)
	}
	if len(response.SwitchSet) != 1 || response.SwitchSet[0].ClusterId != id {
		return fail(verified.target.InvalidResponse("TKE did not confirm the requested cluster's log switches"))
	}
	audit := response.SwitchSet[0].Audit
	if audit == nil || audit.Enable == nil || strings.TrimSpace(audit.ErrorMsg) != "" {
		return fail(&provider.Error{Code: "audit_evidence_unavailable", Message: "TKE did not return the audit switch"})
	}
	shared.SetPostureBool(row, "audit_enabled", audit.Enable)
	evidence["audit_enabled"] = "collected"
	switch audit.Status {
	case "opened", "opening", "closed", "closing":
		shared.SetPosture(row, "audit_configuration_status", audit.Status)
	}
	if shared.CloudRegionPattern.MatchString(audit.TopicRegion) {
		shared.SetPosture(row, "audit_log_topic_region", audit.TopicRegion)
	}
	if shared.CloudRegionPattern.MatchString(audit.LogsetId) {
		shared.SetRelated(row, "audit_logset_ids", []string{audit.LogsetId})
	}
	if shared.CloudRegionPattern.MatchString(audit.TopicId) {
		shared.SetRelated(row, "audit_log_topic_ids", []string{audit.TopicId})
	}
	return nil
}

func collectTKEEncryption(ctx context.Context, verified tencentGroupRuleClient, client tencentDetailSender, id string, row, evidence map[string]any) *provider.Error {
	const enabled, status = "secrets_kms_encryption_enabled", "secrets_kms_encryption_status"
	var response struct{ Status, ErrorMsg string }
	err := verified.send(ctx, client, "tke", "2018-05-25", "DescribeEncryptionStatus", map[string]any{"ClusterId": id}, &response)
	if err != nil || strings.TrimSpace(response.ErrorMsg) != "" {
		issue := shared.AuditReadIssue(verified.target.Op, id, "could not collect TKE KMS encryption status", err)
		evidence[enabled], evidence[status] = shared.StorageEvidenceState(issue), shared.StorageEvidenceState(issue)
		return issue
	}
	evidence[enabled], evidence[status] = "unavailable", "unavailable"
	switch response.Status {
	case "Opened", "Closed", "Opening", "Closing":
		shared.SetPosture(row, status, strings.ToLower(response.Status))
		evidence[status] = "collected"
	}
	if response.Status == "Opened" || response.Status == "Closed" {
		shared.SetPosture(row, enabled, response.Status == "Opened")
		evidence[enabled] = "collected"
	}
	return nil
}

func readTKEEndpointStatus(ctx context.Context, client tencentDetailSender, op, cluster string, public bool) (string, error) {
	request := tchttp.NewCommonRequest("tke", "2018-05-25", "DescribeClusterEndpointStatus")
	request.SetContext(ctx)
	if err := request.SetActionParameters(map[string]any{"ClusterId": cluster, "IsExtranet": public}); err != nil {
		return "", shared.DeepParameterError(op, err)
	}
	response := tchttp.NewCommonResponse()
	if err := client.Send(request, response); err != nil {
		return "", tencentDeepError(op, err)
	}
	var body struct {
		Response struct {
			Status string
			Error  *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			}
		}
	}
	if err := json.Unmarshal(response.GetBody(), &body); err != nil {
		return "", shared.InvalidDatabaseResponse(op, "invalid Tencent cluster endpoint response")
	}
	if err := tencentEnvelopeError(op, body.Response.Error); err != nil {
		return "", err
	}
	switch body.Response.Status {
	case "Created", "Creating", "NotFound", "CreateFailed":
		return body.Response.Status, nil
	default:
		return "", shared.InvalidDatabaseResponse(op, "Tencent returned an unknown cluster endpoint state")
	}
}

func (a *tencentAdapter) collectTKEKey(e shared.ControlPlaneEvidence, signed tencentGroupRuleClient, client tencentDetailSender, cred tc.CredentialIface) error {
	const plugin = "tke-kms-plugin"
	params := map[string]any{"ClusterId": e.Id, "AddonName": plugin}
	read := func(action string, out any) error {
		if err := e.Available(1); err != nil {
			return err
		}
		e.Page.Requests++
		return signed.send(e.Ctx, client, "tke", "2018-05-25", action, params, out)
	}
	var installed struct {
		Addons *[]struct{ AddonName, Phase string }
	}
	if err := read("DescribeAddon", &installed); err != nil {
		return err
	}
	if installed.Addons == nil || len(*installed.Addons) > 1 {
		return signed.target.InvalidResponse("TKE returned an ambiguous KMS component")
	}
	if len(*installed.Addons) == 0 {
		return nil
	}
	pluginInfo := (*installed.Addons)[0]
	if pluginInfo.AddonName != plugin {
		return signed.target.InvalidResponse("TKE returned another component")
	}
	if pluginInfo.Phase != "Succeeded" {
		return nil
	}

	var response struct{ Values string }
	if err := read("DescribeAddonValues", &response); err != nil {
		return err
	}
	var values struct {
		KeyID, Region, Resource string
		Global                  struct {
			Cluster struct {
				ID         string
				LongRegion string
				Uin        json.Number
			}
		}
	}
	if response.Values == "" {
		return nil
	}
	if json.Unmarshal([]byte(response.Values), &values) != nil {
		return signed.target.InvalidResponse("invalid TKE KMS component configuration")
	}
	cluster := values.Global.Cluster
	if (cluster.ID != "" && cluster.ID != e.Id) || (cluster.LongRegion != "" && cluster.LongRegion != signed.target.Region) || (cluster.Uin != "" && cluster.Uin.String() != signed.target.Account) {
		return signed.target.InvalidResponse("TKE returned another cluster's configuration")
	}
	if values.Resource != "secrets" || !shared.CloudKMSUUID.MatchString(values.KeyID) || !shared.CloudRegionPattern.MatchString(values.Region) {
		return nil
	}
	region, err := shared.ExactDetailRegion(values.Region, a.profile.Regions, e.Request.Operation)
	if err != nil {
		return err
	}
	e.CollectManager(1, func() (string, int, error) { return signed.keyManager(e.Ctx, cred, region, values.KeyID) })
	return nil
}
