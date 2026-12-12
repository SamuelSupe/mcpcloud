package huawei

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/global"
	rms "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1"
	rmsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1/model"
	rmsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rms/v1/region"
	"strings"
	"time"
)

const (
	huaweiResourcesOperation         = "huawei.rms.list_all_resources"
	huaweiMetricsOperation           = "huawei.ces.batch_list_metric_data"
	huaweiCostsOperation             = "huawei.bss.list_costs"
	huaweiCCENodesOperation          = "huawei.cce.list_nodes"
	huaweiCCENodePoolsOperation      = "huawei.cce.list_node_pools"
	huaweiVPCListOperation           = "huawei.vpc.list_vpcs"
	huaweiSubnetListOperation        = "huawei.vpc.list_subnets"
	huaweiSecurityGroupListOperation = "huawei.vpc.list_security_groups"
	huaweiDCSListOperation           = "huawei.dcs.list_instances"
	huaweiOBSListOperation           = "huawei.obs.list_buckets"
	huaweiOBSPFSListOperation        = "huawei.obs.list_parallel_file_systems"
	huaweiOBSStorageInfoOperation    = "huawei.obs.get_bucket_storage_info"
	huaweiCESListMetricsOperation    = "huawei.ces.list_metrics"
	huaweiELBListOperation           = "huawei.elb.list_load_balancers"
	huaweiELBListenersOperation      = "huawei.elb.list_listeners"
	huaweiELBPoolsOperation          = "huawei.elb.list_pools"
	huaweiELBMembersOperation        = "huawei.elb.list_members"
)

type huaweiCredKey struct {
	ak, sk, token, scope string
}

type huaweiAdapter struct {
	name            string
	profile         config.Profile
	router          *providerkit.NativeRouter
	basicCredCache  *providerkit.KeyedCache[huaweiCredKey, basic.Credentials]
	globalCredCache *providerkit.KeyedCache[huaweiCredKey, global.Credentials]
}

func newHuaweiAdapter(name string, p config.Profile) *huaweiAdapter {
	a := &huaweiAdapter{
		name:            name,
		profile:         p,
		basicCredCache:  providerkit.NewKeyedCache[huaweiCredKey, basic.Credentials](32, 60*time.Second),
		globalCredCache: providerkit.NewKeyedCache[huaweiCredKey, global.Credentials](8, 60*time.Second),
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderHuawei, func(name string, p config.Profile) (provider.Adapter, error) {
		return newHuaweiAdapter(name, p), nil
	})
}

func (a *huaweiAdapter) Provider() model.Provider { return model.ProviderHuawei }

func (a *huaweiAdapter) Profile() string { return a.name }

func (a *huaweiAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderHuawei, huaweiResourcesOperation, huaweiMetricsOperation, huaweiCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append(c[i].Operations, huaweiIAMPolicyOperation, huaweiIAMAuthorizationSchemaOperation)
		}
		if c[i].Source == model.SourceMetrics && len(a.profile.Scopes.Projects) == 0 {
			c[i].Status = "not_configured"
			c[i].Notes = "requires at least one scopes.projects entry for the project-scoped CES API"
		}
		if c[i].Source == model.SourceCosts && a.profile.Options["billing_site"] == "" {
			c[i].Status = "not_configured"
			c[i].Notes = "requires options.billing_site to select the china or international BSS endpoint"
		}
		if c[i].Source == model.SourceNetworkRules && (len(a.profile.Scopes.Projects) == 0 || !a.allowsNetworkRules()) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !shared.StorageAccessAllowed(a.profile, "obs")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceDatabasePosture && (len(a.profile.Scopes.Projects) == 0 || !shared.DatabasePostureAllowed(a.profile, "rds")) {
			c[i].Status = "not_configured"
		}
	}
	return c
}

func (a *huaweiAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *huaweiAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(48)
	r.Register(shared.Operation(huaweiResourcesOperation, model.ProviderHuawei, "rms", "List Huawei Cloud resources through RMS", map[string]any{"region": map[string]any{"type": "string"}, "type": map[string]any{"type": "string"}, "id": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "enterprise_project_id": map[string]any{"type": "string"}}), a.readRMS)
	r.RegisterAll(shared.RegionalDiskOperations(a.Provider()), a.readRegionalDisk)
	shared.RegisterProductOperations(r, model.ProviderHuawei, "rms", func(ctx context.Context, req provider.NativeRequest, _ shared.NativeProductSpec) (provider.Page, error) {
		req.Operation = huaweiResourcesOperation
		return a.readRMS(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderHuawei, a.showServerDetail)
	r.Register(shared.Operation(huaweiCCENodesOperation, model.ProviderHuawei, "cce", "List nodes in one Huawei CCE cluster", shared.DetailParameters("project_id", "cluster_id")), a.listCCENodes)
	r.Register(shared.Operation(huaweiCCENodePoolsOperation, model.ProviderHuawei, "cce", "List node pools in one Huawei CCE cluster", shared.DetailParameters("project_id", "cluster_id")), a.listCCENodePools)
	r.RegisterAll(huaweiNetworkAndDCSOperations(), a.listHuaweiNetworkOrDCS)
	r.Register(shared.Operation(provider.HuaweiSecurityGroupRulesOperation, model.ProviderHuawei, "vpc", "List normalized VPC V3 security group rules for one project and region", shared.DetailParameters("project_id")), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		if err := (provider.Operation{Name: req.Operation, Parameters: shared.DetailParameters("project_id")}).ValidateParams(req.Params); err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: err.Error()}
		}
		project, err := shared.NativeIdentifier(req.Params, "project_id")
		if err != nil {
			return provider.Page{}, shared.DeepParameterError(req.Operation, err)
		}
		return a.listSecurityGroupRules(ctx, project, req.Region, req.PageToken, req.Limit)
	})
	for _, op := range huaweiOBSOperations() {
		op := op
		if op.Name == huaweiOBSStorageInfoOperation {
			r.Register(op, a.getHuaweiOBSStorageInfo)
		} else {
			r.Register(op, a.listHuaweiOBSBuckets)
		}
	}
	storage := shared.Operation(provider.HuaweiBucketAccessOperation, model.ProviderHuawei, "obs", "Verify an owned OBS bucket and read ACL, policy public status and public access block", shared.DetailParameters("bucket_name"))
	storage.RequestsPerRead = obsAccessRequests
	r.Register(storage, a.readOBSAccess)
	r.Register(shared.ObjectACLOperation(a.Provider()), a.readOBSObjectACL)
	r.RegisterAll(huaweiCESOperations(), a.listHuaweiCESMetrics)
	r.RegisterAll([]provider.Operation{
		shared.Operation(huaweiELBListOperation, model.ProviderHuawei, "elb", "List Huawei ELB load balancers", shared.DetailParameters("project_id")),
		shared.Operation(huaweiELBListenersOperation, model.ProviderHuawei, "elb", "List Huawei ELB listeners", shared.DetailParameters("project_id")),
		shared.Operation(huaweiELBPoolsOperation, model.ProviderHuawei, "elb", "List Huawei ELB backend pools", shared.DetailParameters("project_id")),
		shared.Operation(huaweiELBMembersOperation, model.ProviderHuawei, "elb", "List members and health states in one Huawei ELB backend pool", shared.DetailParameters("project_id", "pool_id")),
	}, a.listELBResources)
	r.Register(shared.RegionalAuditOperation(a.Provider()), a.readCTSTrackers)
	r.Register(huaweiCTSArchiveSpec(), a.readCTSArchive)
	r.Register(huaweiCTSLTSSpec(), a.readCTSLTS)
	r.Register(huaweiRDSTLSSpec(), a.readRDSTLSParameters)
	r.Register(huaweiPostgresHBASpec(), a.evaluatePostgresHBA)
	r.RegisterMany(huaweiIAMOperations(), a.readIAMEvidence)
	shared.RegisterDeepDetailOperations(r, model.ProviderHuawei, a.readDeepDetail)
	return r
}

func (a *huaweiAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *huaweiAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderHuawei, a.profile, []string{"HUAWEICLOUD_SDK_AK", "HUAWEICLOUD_SDK_SK"})
}

func (a *huaweiAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceDatabasePosture {
		return a.listRDSPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanOBSAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		if len(req.Accounts) != 1 {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: provider.HuaweiSecurityGroupRulesOperation, Message: "Huawei network rules require one configured project per target"}
		}
		return a.listSecurityGroupRules(ctx, req.Accounts[0], req.Region, req.PageToken, req.Limit)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	if req.Source != model.SourceResources && req.Source != model.SourceIAM {
		return provider.Page{}, shared.UnsupportedSource(req.Source, huaweiResourcesOperation)
	}
	page, err := a.list(ctx, map[string]string{"region": req.Region}, req.Accounts, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = shared.DomainPage(page, "iam")
	}
	return page, err
}

func (a *huaweiAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *huaweiAdapter) readRMS(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	region, err := shared.NativeInventoryRegion(req, "region")
	if err != nil {
		return provider.Page{}, err
	}
	params := map[string]string{"region": region}
	for _, key := range []string{"type", "id", "name", "enterprise_project_id"} {
		value, err := shared.NativeString(req.Params, key)
		if err != nil {
			return provider.Page{}, err
		}
		if value != "" {
			params[key] = value
		}
	}
	return a.list(ctx, params, nil, req.PageToken, req.Limit)
}

func (a *huaweiAdapter) list(ctx context.Context, params map[string]string, requested []string, pageToken string, limit int) (provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	configured, label := a.profile.Scopes.Projects, "project"
	if len(configured) == 0 {
		configured, label = a.profile.Scopes.Accounts, "account"
	}
	scopes, err := shared.RestrictValues(configured, requested, huaweiResourcesOperation, label)
	if err != nil {
		return provider.Page{}, err
	}
	credential, err := a.huaweiGlobalCredential(huaweiResourcesOperation)
	if err != nil {
		return provider.Page{}, err
	}
	// The global RMS endpoint's SDK region must not restrict an unscoped
	// inventory read to resources in cn-north-4.
	region := rmsregion.CN_NORTH_4
	hc, err := rms.RmsClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "authentication_error", Operation: huaweiResourcesOperation, Message: err.Error()}
	}
	// SafeBuild resolves the RMS domain. Project IDs on individual resources
	// identify a different scope and cannot be used to match an account.
	if label == "account" && len(scopes) > 0 && !shared.StringIn(scopes, credential.DomainId) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: huaweiResourcesOperation, Message: "credential domain does not match the selected account"}
	}
	client := rms.NewRmsClient(hc)
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	limit32 := int32(limit)
	request := &rmsmodel.ListAllResourcesRequest{Limit: &limit32}
	regionID := params["region"]
	if regionID == "" && len(a.profile.Regions) == 1 {
		regionID = a.profile.Regions[0]
	}
	if regionID != "" && regionID != "*" {
		request.RegionId = &regionID
	}
	if pageToken != "" {
		request.Marker = &pageToken
	}
	if value := params["type"]; value != "" {
		request.Type = &value
	}
	if value := params["id"]; value != "" {
		request.Id = &value
	}
	if value := params["name"]; value != "" {
		request.Name = &value
	}
	if value := params["enterprise_project_id"]; value != "" {
		request.EpId = &value
	}
	response, err := client.ListAllResources(request)
	if ctx.Err() != nil {
		return provider.Page{}, ctx.Err()
	}
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "huawei_api_error", Operation: huaweiResourcesOperation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
	}
	var resources []rmsmodel.ResourceEntity
	if response.Resources != nil {
		resources = *response.Resources
	}
	rows := make([]map[string]any, 0, len(resources))
	now := time.Now().UTC()
	for _, resource := range resources {
		if label == "project" && !shared.StringIn(scopes, shared.Deref(resource.ProjectId)) {
			continue
		}
		row := a.row(resource, now)
		if label == "account" && len(scopes) > 0 {
			row["scope"].(map[string]any)["account_id"] = credential.DomainId
		}
		rows = append(rows, row)
	}
	next := ""
	if response.PageInfo != nil && response.PageInfo.NextMarker != nil {
		next = *response.PageInfo.NextMarker
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(resources), Requests: 1}, nil
}

func (a *huaweiAdapter) row(resource rmsmodel.ResourceEntity, observed time.Time) map[string]any {
	id, name, service, nativeType, region, project := "", "", "", "", "", ""
	if resource.Id != nil {
		id = *resource.Id
	}
	if resource.Name != nil {
		name = *resource.Name
	}
	if resource.Provider != nil {
		service = *resource.Provider
	}
	if resource.Type != nil {
		nativeType = service + "." + *resource.Type
	}
	if resource.RegionId != nil {
		region = *resource.RegionId
	}
	if resource.ProjectId != nil {
		project = *resource.ProjectId
	}
	row := shared.BaseRow(model.ProviderHuawei, a.name, id, name, service, nativeType, region, "", observed)
	scope := row["scope"].(map[string]any)
	scope["project_id"] = project
	scope["resource_group_id"] = shared.Deref(resource.EpId)
	row["state"] = shared.Deref(resource.ProvisioningState)
	tags := map[string]any{}
	for key, value := range resource.Tags {
		tags[key] = value
	}
	row["tags"] = tags
	attrs := row["attributes"].(map[string]any)
	attrs["project_name"] = shared.Deref(resource.ProjectName)
	attrs["enterprise_project_name"] = shared.Deref(resource.EpName)
	for key, value := range map[string]*string{"created_at": resource.Created, "updated_at": resource.Updated} {
		if value == nil {
			continue
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, *value); err == nil {
				row[key] = parsed.UTC().Format(time.RFC3339Nano)
				break
			}
		}
	}
	native := row["native"].(map[string]any)
	native["provider_type"] = nativeType
	return row
}
