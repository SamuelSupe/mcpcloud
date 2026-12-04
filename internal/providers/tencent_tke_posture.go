package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"

	tc "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func tencentTKEEndpointOperation() provider.Operation {
	op := operation(provider.TencentTKEEndpointStatusOperation, model.ProviderTencent, "tke", "Read endpoint, audit and KMS encryption evidence for one TKE cluster", detailParameters("cluster_id"))
	op.RequestsPerRead = 9
	return operationEvidence(op, "sts:GetCallerIdentity tke:DescribeClusterEndpointStatus tke:DescribeClusterEndpoints tke:DescribeLogSwitches tke:DescribeEncryptionStatus tke:DescribeAddon tke:DescribeAddonValues kms:DescribeKey", "attributes.posture.public_endpoint_status attributes.posture.private_endpoint_status attributes.posture.public_endpoint_enabled attributes.posture.private_endpoint_enabled attributes.posture.authorized_source_cidrs attributes.posture.audit_enabled attributes.posture.audit_configuration_status attributes.posture.audit_log_topic_region attributes.posture.secrets_encryption_key_manager attributes.posture.secrets_kms_encryption_enabled attributes.posture.secrets_kms_encryption_status attributes.related.security_group_ids attributes.related.subnet_ids attributes.related.audit_logset_ids attributes.related.audit_log_topic_ids attributes.evidence")
}

func (a *tencentAdapter) readTKEEndpointPosture(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := tencentTKEEndpointOperation()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "TKE endpoint status is a single-resource read"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < 3 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "TKE endpoint status requires caller verification and two endpoint reads"}
	}
	id, err := nativeIdentifier(req.Params, "cluster_id")
	if err != nil || !cloudRegionPattern.MatchString(id) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "cluster_id must identify one TKE cluster"}
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.credential()
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	identityClient, err := a.openGroupRules(ctx, groupRuleTarget{profile: a.name, account: account, region: region, op: op.Name, cloud: a.Provider()})
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	actual, err := identityClient.identity(ctx)
	if err != nil {
		return page, err
	}
	if actual != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "Tencent caller account does not match the configured account"}
	}
	client := newTencentTKEDetailClient(cfg, region)
	verified := identityClient.(tencentGroupRuleClient)
	row := newDeepDetailRow(a.Provider(), a.name, id, id, "tke", "QCS::TKE::Cluster", "kubernetes", "cluster", region, account)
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
				if containsAny(strings.ToLower(upstream.Code), "unauthorized", "permission", "accessdenied", "forbidden") {
					issue.Code = "permission_denied"
				}
			}
			evidence[endpoint.name+"_status"] = storageEvidenceState(issue)
			evidence[endpoint.name+"_enabled"] = evidence[endpoint.name+"_status"]
			if page.Incomplete == nil {
				page.Incomplete = issue
			}
			continue
		}
		setPosture(row, endpoint.name+"_status", status)
		switch status {
		case "Created":
			setPosture(row, endpoint.name+"_enabled", true)
		case "NotFound":
			setPosture(row, endpoint.name+"_enabled", false)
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
				page.Incomplete = auditReadIssue(op.Name, id, "TKE control plane evidence collection was interrupted", err)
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
		e := newControlPlaneEvidence(ctx, req, id, &page)
		if err := a.collectTKEKey(e, verified, client, cfg); err != nil {
			e.fail(manager, err)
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
		issue := auditReadIssue(verified.target.op, id, "could not collect TKE endpoint access configuration", err)
		evidence[aclField] = storageEvidenceState(issue)
		evidence["related"] = map[string]any{"security_group_ids": storageEvidenceState(issue), "subnet_ids": storageEvidenceState(issue)}
		return issue
	}
	if access.SecurityGroup != "" || access.IntranetSecurityGroup != "" {
		setRelated(row, "security_group_ids", []string{access.SecurityGroup, access.IntranetSecurityGroup})
	}
	if access.ClusterIntranetSubnetId != "" {
		setRelated(row, "subnet_ids", []string{access.ClusterIntranetSubnetId})
	}
	if access.ClusterExternalACL != nil {
		cidrs := make([]string, 0, len(*access.ClusterExternalACL))
		for _, value := range *access.ClusterExternalACL {
			cidr, err := netip.ParsePrefix(value)
			if err != nil {
				address, err := netip.ParseAddr(value)
				if err != nil || address.Zone() != "" {
					return &provider.Error{Code: "invalid_provider_response", Operation: verified.target.op, ResourceID: id, Message: "TKE returned an unrecognized endpoint ACL entry"}
				}
				cidr = netip.PrefixFrom(address, address.BitLen())
			}
			cidrs = append(cidrs, cidr.Masked().String())
		}
		setPosture(row, aclField, cidrs)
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
		issue := auditReadIssue(verified.target.op, id, "could not collect the TKE control plane audit switch", err)
		evidence["audit_enabled"] = storageEvidenceState(issue)
		return issue
	}
	params := map[string]any{"ClusterIds": []string{id}, "ClusterType": "tke"}
	if err := verified.send(ctx, client, "tke", "2018-05-25", "DescribeLogSwitches", params, &response); err != nil {
		return fail(err)
	}
	if len(response.SwitchSet) != 1 || response.SwitchSet[0].ClusterId != id {
		return fail(verified.target.invalidResponse("TKE did not confirm the requested cluster's log switches"))
	}
	audit := response.SwitchSet[0].Audit
	if audit == nil || audit.Enable == nil || strings.TrimSpace(audit.ErrorMsg) != "" {
		return fail(&provider.Error{Code: "audit_evidence_unavailable", Message: "TKE did not return the audit switch"})
	}
	setPostureBool(row, "audit_enabled", audit.Enable)
	evidence["audit_enabled"] = "collected"
	switch audit.Status {
	case "opened", "opening", "closed", "closing":
		setPosture(row, "audit_configuration_status", audit.Status)
	}
	if cloudRegionPattern.MatchString(audit.TopicRegion) {
		setPosture(row, "audit_log_topic_region", audit.TopicRegion)
	}
	if cloudRegionPattern.MatchString(audit.LogsetId) {
		setRelated(row, "audit_logset_ids", []string{audit.LogsetId})
	}
	if cloudRegionPattern.MatchString(audit.TopicId) {
		setRelated(row, "audit_log_topic_ids", []string{audit.TopicId})
	}
	return nil
}

func collectTKEEncryption(ctx context.Context, verified tencentGroupRuleClient, client tencentDetailSender, id string, row, evidence map[string]any) *provider.Error {
	const enabled, status = "secrets_kms_encryption_enabled", "secrets_kms_encryption_status"
	var response struct{ Status, ErrorMsg string }
	err := verified.send(ctx, client, "tke", "2018-05-25", "DescribeEncryptionStatus", map[string]any{"ClusterId": id}, &response)
	if err != nil || strings.TrimSpace(response.ErrorMsg) != "" {
		issue := auditReadIssue(verified.target.op, id, "could not collect TKE KMS encryption status", err)
		evidence[enabled], evidence[status] = storageEvidenceState(issue), storageEvidenceState(issue)
		return issue
	}
	evidence[enabled], evidence[status] = "unavailable", "unavailable"
	switch response.Status {
	case "Opened", "Closed", "Opening", "Closing":
		setPosture(row, status, strings.ToLower(response.Status))
		evidence[status] = "collected"
	}
	if response.Status == "Opened" || response.Status == "Closed" {
		setPosture(row, enabled, response.Status == "Opened")
		evidence[enabled] = "collected"
	}
	return nil
}

func readTKEEndpointStatus(ctx context.Context, client tencentDetailSender, op, cluster string, public bool) (string, error) {
	request := tchttp.NewCommonRequest("tke", "2018-05-25", "DescribeClusterEndpointStatus")
	request.SetContext(ctx)
	if err := request.SetActionParameters(map[string]any{"ClusterId": cluster, "IsExtranet": public}); err != nil {
		return "", deepParameterError(op, err)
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
		return "", invalidDatabaseResponse(op, "invalid Tencent cluster endpoint response")
	}
	if err := tencentEnvelopeError(op, body.Response.Error); err != nil {
		return "", err
	}
	switch body.Response.Status {
	case "Created", "Creating", "NotFound", "CreateFailed":
		return body.Response.Status, nil
	default:
		return "", invalidDatabaseResponse(op, "Tencent returned an unknown cluster endpoint state")
	}
}

func (a *tencentAdapter) collectTKEKey(e controlPlaneEvidence, signed tencentGroupRuleClient, client tencentDetailSender, cred tc.CredentialIface) error {
	const plugin = "tke-kms-plugin"
	params := map[string]any{"ClusterId": e.id, "AddonName": plugin}
	read := func(action string, out any) error {
		if err := e.available(1); err != nil {
			return err
		}
		e.page.Requests++
		return signed.send(e.ctx, client, "tke", "2018-05-25", action, params, out)
	}
	var installed struct {
		Addons *[]struct{ AddonName, Phase string }
	}
	if err := read("DescribeAddon", &installed); err != nil {
		return err
	}
	if installed.Addons == nil || len(*installed.Addons) > 1 {
		return signed.target.invalidResponse("TKE returned an ambiguous KMS component")
	}
	if len(*installed.Addons) == 0 {
		return nil
	}
	pluginInfo := (*installed.Addons)[0]
	if pluginInfo.AddonName != plugin {
		return signed.target.invalidResponse("TKE returned another component")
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
		return signed.target.invalidResponse("invalid TKE KMS component configuration")
	}
	cluster := values.Global.Cluster
	if (cluster.ID != "" && cluster.ID != e.id) || (cluster.LongRegion != "" && cluster.LongRegion != signed.target.region) || (cluster.Uin != "" && cluster.Uin.String() != signed.target.account) {
		return signed.target.invalidResponse("TKE returned another cluster's configuration")
	}
	if values.Resource != "secrets" || !cloudKMSUUID.MatchString(values.KeyID) || !cloudRegionPattern.MatchString(values.Region) {
		return nil
	}
	region, err := exactDetailRegion(values.Region, a.profile.Regions, e.request.Operation)
	if err != nil {
		return err
	}
	e.collectManager(1, func() (string, int, error) { return signed.keyManager(e.ctx, cred, region, values.KeyID) })
	return nil
}
