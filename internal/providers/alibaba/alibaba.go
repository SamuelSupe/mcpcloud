package alibaba

import (
	"context"
	"encoding/json"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	aliresource "github.com/aliyun/alibaba-cloud-sdk-go/services/resourcecenter"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"time"
)

const (
	alibabaResourcesOperation = "alibaba.resourcecenter.search_resources"
	alibabaMetricsOperation   = "alibaba.cms.describe_metric_list"
	alibabaCostsOperation     = "alibaba.bssopenapi.query_instance_bill"
)

type alibabaClientKey struct {
	region, access, secret, token string
}

type alibabaAdapter struct {
	name    string
	profile config.Profile
	router  *providerkit.NativeRouter
}

func newAlibabaAdapter(name string, p config.Profile) *alibabaAdapter {
	a := &alibabaAdapter{
		name:    name,
		profile: p,
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderAlibaba, func(name string, p config.Profile) (provider.Adapter, error) {
		return newAlibabaAdapter(name, p), nil
	})
}

func (a *alibabaAdapter) Provider() model.Provider { return model.ProviderAlibaba }

func (a *alibabaAdapter) Profile() string { return a.name }

func (a *alibabaAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderAlibaba, alibabaResourcesOperation, alibabaMetricsOperation, alibabaCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append(c[i].Operations, alibabaRolePoliciesOperation, alibabaPolicyVersionOperation)
		}
		if c[i].Source == model.SourceNetworkRules && !shared.GroupRulesConfigured(a.profile, "ecs") {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !shared.StorageAccessAllowed(a.profile, "oss")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceMetrics && len(a.profile.Scopes.Accounts) != 1 {
			c[i].Status = "not_configured"
			c[i].Notes = "requires exactly one scopes.accounts entry because CloudMonitor does not select a target account"
		}
	}
	return c
}

func (a *alibabaAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *alibabaAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(40)
	r.Register(shared.Operation(alibabaResourcesOperation, model.ProviderAlibaba, "resourcecenter", "Search Alibaba Cloud Resource Center by resource group, region, or one tag key/value pair", map[string]any{"view": map[string]any{"type": "string"}, "resource_type": map[string]any{"type": "string"}, "resource_id": map[string]any{"type": "string"}, "resource_name": map[string]any{"type": "string"}, "resource_group_id": map[string]any{"type": "string"}, "tag_key": map[string]any{"type": "string"}, "tag_value": map[string]any{"type": "string"}, "region": map[string]any{"type": "string"}}), a.readResourceCenter)
	r.RegisterAll(shared.RegionalDiskOperations(a.Provider()), a.readRegionalDisk)
	r.Register(shared.Operation(provider.AlibabaSecurityGroupRulesOperation, model.ProviderAlibaba, "ecs", "Describe one Alibaba ECS security group's rules using provider pagination", shared.DetailParameters("security_group_id")), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		if req.Limit != 0 && (req.Limit < 10 || req.Limit > 1000) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: "Alibaba ECS security group rules require a page size between 10 and 1000"}
		}
		target, err := shared.NewGroupRuleTarget(a, a.profile, "ecs", provider.AlibabaSecurityGroupRulesOperation, req.Region, nil)
		if err != nil {
			return provider.Page{}, err
		}
		return target.Native(ctx, req, true, a.openGroupRules)
	})
	storage := shared.Operation(provider.AlibabaBucketAccessOperation, model.ProviderAlibaba, "oss", "Verify one owned OSS bucket and read ACL, policy status and account/bucket public access block", shared.DetailParameters("bucket_name"))
	storage.RequestsPerRead = alibabaOSSReadRequests
	r.Register(storage, a.readOSSAccess)
	r.Register(shared.ObjectACLOperation(a.Provider()), a.readOSSObjectACL)
	shared.RegisterProductOperations(r, model.ProviderAlibaba, "resourcecenter", func(ctx context.Context, req provider.NativeRequest, _ shared.NativeProductSpec) (provider.Page, error) {
		req.Operation = alibabaResourcesOperation
		return a.readResourceCenter(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderAlibaba, a.describeInstanceAttribute)
	r.Register(shared.RegionalAuditOperation(a.Provider()), a.readTrailAudit)
	r.Register(alibabaACKAuditSpec(), a.readACKAudit)
	r.Register(alibabaControlPlaneOperation(), a.readACKAudit)
	r.Register(shared.RegionalDatabaseSecurityOperation(a.Provider()), a.readDatabaseSecurity)
	r.Register(alibabaPostgresHBASpec(), a.evaluatePostgresHBA)
	r.RegisterMany(alibabaRAMOperations(), a.readRAMEvidence)
	shared.RegisterDeepDetailOperations(r, model.ProviderAlibaba, a.readDeepDetail)
	return r
}

func (a *alibabaAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *alibabaAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderAlibaba, a.profile, []string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET"})
}

func (a *alibabaAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanOSSAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		target, err := shared.NewGroupRuleTarget(a, a.profile, "ecs", provider.AlibabaSecurityGroupRulesOperation, req.Region, req.Accounts)
		if err != nil {
			return provider.Page{}, err
		}
		return target.Query(ctx, req, a.openGroupRules)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	if req.Source != model.SourceResources && req.Source != model.SourceIAM {
		return provider.Page{}, shared.UnsupportedSource(req.Source, alibabaResourcesOperation)
	}
	if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, alibabaResourcesOperation, "account"); err != nil {
		return provider.Page{}, err
	}
	filters := map[string][]string{}
	if req.Region != "" && req.Region != "*" {
		filters["RegionId"] = []string{req.Region}
	}
	page, err := a.search(ctx, a.profile.Options["resource_view"], filters, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = shared.DomainPage(page, "iam")
	}
	return page, err
}

func (a *alibabaAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *alibabaAdapter) readResourceCenter(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	view, err := shared.NativeString(req.Params, "view")
	if err != nil {
		return provider.Page{}, err
	}
	configuredView := a.profile.Options["resource_view"]
	if configuredView != "" {
		if view != "" && view != configuredView {
			return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: alibabaResourcesOperation, Message: "resource view is outside the profile allowlist"}
		}
		view = configuredView
	}
	filters := map[string][]string{}
	for param, key := range map[string]string{"resource_type": "ResourceType", "resource_id": "ResourceId", "resource_name": "ResourceName", "resource_group_id": "ResourceGroupId", "region": "RegionId"} {
		value, err := shared.NativeString(req.Params, param)
		if err != nil {
			return provider.Page{}, err
		}
		if value != "" {
			filters[key] = []string{value}
		}
	}
	tagKey, err := shared.NativeString(req.Params, "tag_key")
	if err != nil {
		return provider.Page{}, err
	}
	tagValue, err := shared.NativeString(req.Params, "tag_value")
	if err != nil {
		return provider.Page{}, err
	}
	if tag, ok := alibabaTagFilter(tagKey, tagValue); ok {
		filters["Tag"] = []string{tag}
	}
	return a.search(ctx, view, filters, req.PageToken, req.Limit)
}

// SearchResources accepts one Tag filter encoded as a JSON key/value object.
// A key or value alone is valid upstream; we never interpolate either into JSON.
func alibabaTagFilter(key, value string) (string, bool) {
	if key == "" && value == "" {
		return "", false
	}
	tag := map[string]string{}
	if key != "" {
		tag["key"] = key
	}
	if value != "" {
		tag["value"] = value
	}
	encoded, _ := json.Marshal(tag)
	return string(encoded), true
}

func (a *alibabaAdapter) client() (*aliresource.Client, error) {
	region := "cn-hangzhou"
	if len(a.profile.Regions) > 0 && a.profile.Regions[0] != "*" {
		region = a.profile.Regions[0]
	}
	cred, err := alibabaSDKCredential(a.profile, alibabaResourcesOperation)
	if err != nil {
		return nil, err
	}
	// The no-argument SDK constructor panics. A nil credential selects the SDK default chain.
	return aliresource.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

func (a *alibabaAdapter) search(ctx context.Context, view string, filters map[string][]string, pageToken string, limit int) (provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	client, err := a.client()
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "authentication_error", Operation: alibabaResourcesOperation, Message: err.Error()}
	}
	client.SetTransport(alibabaSafeTransport(ctx))
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	request := newAlibabaSearchResourcesRequest()
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return provider.Page{}, ctx.Err()
		}
		request.SetReadTimeout(remaining)
		connectTimeout := shared.MinDuration(10*time.Second, remaining)
		request.SetConnectTimeout(connectTimeout)
	}
	request.MaxResults = requests.NewInteger(limit)
	request.NextToken = pageToken
	request.View = view
	if len(filters) > 0 {
		items := make([]aliresource.SearchResourcesFilter, 0, len(filters))
		for key, values := range filters {
			values := append([]string(nil), values...)
			matchType := "Equals"
			if key == "Tag" {
				matchType = "Contains"
			}
			items = append(items, aliresource.SearchResourcesFilter{Key: key, MatchType: matchType, Value: &values})
		}
		request.Filter = &items
	}
	response, err := client.SearchResources(request)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "alibaba_api_error", Operation: alibabaResourcesOperation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	rows := make([]map[string]any, 0, len(response.Resources))
	now := time.Now().UTC()
	for _, resource := range response.Resources {
		service := alibabaService(resource.ResourceType)
		row := shared.BaseRow(model.ProviderAlibaba, a.name, resource.ResourceId, resource.ResourceName, service, resource.ResourceType, resource.RegionId, resource.AccountId, now)
		row["domain"], row["kind"] = shared.ClassifyAlibabaInventory(resource.ResourceType)
		row["zone"] = resource.ZoneId
		scope := row["scope"].(map[string]any)
		scope["resource_group_id"] = resource.ResourceGroupId
		tags := map[string]any{}
		for _, tag := range resource.Tags {
			tags[tag.Key] = tag.Value
		}
		row["tags"] = tags
		attrs := row["attributes"].(map[string]any)
		attrs["ip_addresses"] = resource.IpAddresses
		native := row["native"].(map[string]any)
		native["resource_type"] = resource.ResourceType
		if parsed, err := time.Parse(time.RFC3339, resource.CreateTime); err == nil {
			row["created_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		if parsed, err := time.Parse(time.RFC3339, resource.ExpireTime); err == nil {
			attrs["expires_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		rows = append(rows, row)
	}
	return provider.Page{Rows: rows, NextToken: response.NextToken, Scanned: len(rows), Requests: 1}, nil
}

func newAlibabaSearchResourcesRequest() *aliresource.SearchResourcesRequest {
	request := aliresource.CreateSearchResourcesRequest()
	// Resource Center is global. Avoid the SDK's invalid regional TLS endpoint.
	request.Scheme = "https"
	request.SetDomain("resourcecenter.aliyuncs.com")
	return request
}

func alibabaService(resourceType string) string {
	parts := strings.Split(resourceType, "::")
	if len(parts) >= 2 {
		return strings.ToLower(parts[1])
	}
	return "resourcecenter"
}
