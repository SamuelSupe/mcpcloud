package tencent

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"strings"
	"time"
)

const (
	tencentResourcesOperation = "tencent.cloudrc.search_resources"
	tencentMetricsOperation   = "tencent.monitor.get_monitor_data"
	tencentCostsOperation     = "tencent.billing.describe_cost_explorer_summary"
)

type tencentClientKey struct {
	endpoint, region, credKey string
}

type tencentAdapter struct {
	name        string
	profile     config.Profile
	router      *providerkit.NativeRouter
	credCache   *providerkit.KeyedCache[string, tencent.CredentialIface]
	clientCache *providerkit.KeyedCache[tencentClientKey, *tencent.Client]
}

func newTencentAdapter(name string, p config.Profile) *tencentAdapter {
	a := &tencentAdapter{
		name:        name,
		profile:     p,
		credCache:   providerkit.NewKeyedCache[string, tencent.CredentialIface](4, 60*time.Second),
		clientCache: providerkit.NewKeyedCache[tencentClientKey, *tencent.Client](32, 60*time.Second),
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderTencent, func(name string, p config.Profile) (provider.Adapter, error) {
		return newTencentAdapter(name, p), nil
	})
}

func (a *tencentAdapter) Provider() model.Provider { return model.ProviderTencent }

func (a *tencentAdapter) Profile() string { return a.name }

func (a *tencentAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderTencent, tencentResourcesOperation, tencentMetricsOperation, tencentCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append(c[i].Operations, tencentCAMRolePoliciesOperation, tencentCAMPolicyOperation)
		}
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !shared.StorageAccessAllowed(a.profile, "cos")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceNetworkRules && !shared.GroupRulesConfigured(a.profile, "vpc") {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceCosts && a.profile.Options["billing_source"] == "intl_partner_customer" {
			c[i].Operations = []string{tencentPartnerCostsOperation}
			c[i].Notes = "International partner customer billing statement; Business dimension, totalCost, daily; currency USD is configured, not returned by summary API"
			if a.profile.Options["billing_currency"] != "USD" {
				c[i].Status = "not_configured"
			}
		}
		if c[i].Source == model.SourceResources && a.profile.Options["resource_mode"] == "direct" {
			c[i].Operations = append([]string{tencentDirectResourcesOperation}, tencentDirectResourceOperations...)
			c[i].Domains = []string{"compute", "database", "kubernetes", "network", "storage"}
			c[i].Kinds = []string{"instance", "database", "cache", "cluster", "load_balancer", "public_ip", "nat_gateway", "bucket"}
			c[i].Notes = "Direct product inventory: CVM, MySQL, Redis, TKE, CLB, EIP, NAT and COS only; one exact region and one configured account; CVM rows include addresses; no snapshot guarantee"
			if len(a.profile.Scopes.Accounts) != 1 || !shared.HasExactRegion(a.profile.Regions) {
				c[i].Status = "not_configured"
			}
		}
		if (c[i].Source == model.SourceMetrics || c[i].Source == model.SourceCosts) && len(a.profile.Scopes.Accounts) != 1 {
			c[i].Status = "not_configured"
			c[i].Notes = "requires exactly one scopes.accounts entry because these APIs do not select or return a target account"
		}
		if c[i].Source == model.SourceMetrics && !shared.HasExactRegion(a.profile.Regions) {
			c[i].Status = "not_configured"
			c[i].Notes = "requires at least one exact profile region and exactly one scopes.accounts entry"
		}
		if c[i].Source == model.SourceCosts && a.profile.Options["billing_currency"] == "" {
			c[i].Status = "not_configured"
			c[i].Notes = "requires options.billing_currency because the cost summary API does not return a currency; exactly one scopes.accounts entry is also required"
		}
	}
	return c
}

func (a *tencentAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *tencentAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(64)
	r.Register(shared.Operation(tencentResourcesOperation, model.ProviderTencent, "cloudrc", "Search Tencent Cloud Resource Center", map[string]any{"view_id": map[string]any{"type": "string"}, "resource_type": map[string]any{"type": "string"}, "resource_id": map[string]any{"type": "string"}, "resource_alias": map[string]any{"type": "string"}, "region": map[string]any{"type": "string"}, "zone": map[string]any{"type": "string"}, "vpc_id": map[string]any{"type": "string"}, "subnet_id": map[string]any{"type": "string"}}), a.readCloudRC)
	r.RegisterAll(shared.RegionalDiskOperations(a.Provider()), a.readRegionalDisk)
	r.Register(shared.Operation(provider.TencentSecurityGroupRulesOperation, model.ProviderTencent, "vpc", "Read all rules for one Tencent VPC security group. Returns one provider response", shared.DetailParameters("security_group_id")), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		target, err := shared.NewGroupRuleTarget(a, a.profile, "vpc", provider.TencentSecurityGroupRulesOperation, req.Region, nil)
		if err != nil {
			return provider.Page{}, err
		}
		return target.Native(ctx, req, false, a.openGroupRules)
	})
	shared.RegisterProductOperations(r, model.ProviderTencent, "cloudrc", func(ctx context.Context, req provider.NativeRequest, _ shared.NativeProductSpec) (provider.Page, error) {
		req.Operation = tencentResourcesOperation
		return a.readCloudRC(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderTencent, a.describeCVMInstance)
	r.Register(tencentNodesOperation(), a.readClusterNodes)
	r.Register(tencentTKEEndpointOperation(), a.readTKEEndpointPosture)
	r.Register(tencentRedisOperation(), a.readRedisDetail)
	for _, op := range tencentVPCOperations() {
		spec := tencentVPCSpecs[op.Name]
		r.Register(op, func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
			return a.readVPCDetail(ctx, req, spec)
		})
	}
	r.RegisterAll(tencentVPCListOperations(), a.readVPCList)
	r.RegisterAll(tencentProductListOperations(), a.readProductList)
	r.Register(tencentCLBOperation(), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		return a.readCLBDetail(ctx, req, tencentCLBSpec)
	})
	r.Register(tencentListenersOperation(), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		return a.readCLBListeners(ctx, req, tencentCLBSpec)
	})
	r.Register(tencentCLBListOperation(), a.readCLBList)
	r.RegisterAll(tencentTargetOperations(), a.readCLBTargets)
	r.RegisterAll(tencentNATRuleOperations(), a.readNATRules)
	r.Register(tencentCOSConfigOperation(), a.readCOSConfig)
	r.Register(tencentCOSListOp(), a.readCOSList)
	r.Register(shared.Operation(provider.TencentBucketAccessOperation, model.ProviderTencent, "cos", "Verify COS bucket owner and region and read ACL and policy evidence", shared.DetailParameters("bucket")), a.readCOSAccess)
	r.Register(shared.ObjectACLOperation(a.Provider()), a.readCOSObjectACL)
	r.Register(cosFolderACLSpec(), a.readCOSFolderACLChain)
	r.Register(shared.RegionalAuditOperation(a.Provider()), a.readCloudAuditTrack)
	r.Register(tencentAuditArchiveSpec(), a.readCloudAuditArchive)
	r.Register(tencentCLSAuditSpec(), a.readCloudAuditStream)
	r.Register(tencentKafkaAuditSpec(), a.readCloudAuditStream)
	r.Register(shared.RegionalDatabaseSecurityOperation(a.Provider()), a.readDatabaseSecurity)
	r.RegisterMany(tencentCAMOperations(), a.readCAMEvidence)
	shared.RegisterDeepDetailOperations(r, model.ProviderTencent, a.readDeepDetail)
	return r
}

func (a *tencentAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *tencentAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderTencent, a.profile, []string{"TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY"})
}

func (a *tencentAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanCOSAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		target, err := shared.NewGroupRuleTarget(a, a.profile, "vpc", provider.TencentSecurityGroupRulesOperation, req.Region, req.Accounts)
		if err != nil {
			return provider.Page{}, err
		}
		return target.Query(ctx, req, a.openGroupRules)
	}
	if req.Source == model.SourceResources && a.profile.Options["resource_mode"] == "direct" {
		return a.queryDirectResources(ctx, req)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	if req.Source != model.SourceResources && req.Source != model.SourceIAM {
		return provider.Page{}, shared.UnsupportedSource(req.Source, tencentResourcesOperation)
	}
	if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, tencentResourcesOperation, "account"); err != nil {
		return provider.Page{}, err
	}
	filters := map[string][]string{}
	if req.Region != "" && req.Region != "*" {
		filters["RegionCode"] = []string{req.Region}
	}
	page, err := a.search(ctx, a.profile.Options["resource_view_id"], filters, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = shared.DomainPage(page, "iam")
	}
	return page, err
}

func (a *tencentAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *tencentAdapter) readCloudRC(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	view, err := shared.NativeString(req.Params, "view_id")
	if err != nil {
		return provider.Page{}, err
	}
	configuredView := a.profile.Options["resource_view_id"]
	if configuredView != "" {
		if view != "" && view != configuredView {
			return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: tencentResourcesOperation, Message: "resource view is outside the profile allowlist"}
		}
		view = configuredView
	}
	filters := map[string][]string{}
	for param, key := range map[string]string{"resource_type": "ResourceType", "resource_id": "ResourceId", "resource_alias": "ResourceAlias", "region": "RegionCode", "zone": "ZoneCode", "vpc_id": "VpcId", "subnet_id": "SubnetId"} {
		value, err := shared.NativeString(req.Params, param)
		if err != nil {
			return provider.Page{}, err
		}
		if value != "" {
			filters[key] = []string{value}
		}
	}
	return a.search(ctx, view, filters, req.PageToken, req.Limit)
}

func (a *tencentAdapter) credentialKey() string {
	if a.profile.Credential.Source == "env" {
		return shared.EnvValue(a.profile, "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_ID") + "|" +
			shared.EnvValue(a.profile, "TENCENTCLOUD_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY") + "|" +
			shared.EnvValue(a.profile, "TENCENTCLOUD_TOKEN", "TENCENTCLOUD_TOKEN")
	}
	return "default"
}

func (a *tencentAdapter) credential() (tencent.CredentialIface, error) {
	load := func() (tencent.CredentialIface, error) {
		if a.profile.Credential.Source == "env" {
			id := shared.EnvValue(a.profile, "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_ID")
			key := shared.EnvValue(a.profile, "TENCENTCLOUD_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")
			token := shared.EnvValue(a.profile, "TENCENTCLOUD_TOKEN", "TENCENTCLOUD_TOKEN")
			if id == "" || key == "" {
				return nil, &provider.Error{Code: "missing_credentials", Operation: tencentResourcesOperation, Message: "Tencent Cloud credential environment variables are not set"}
			}
			if token != "" {
				return tencent.NewTokenCredential(id, key, token), nil
			}
			return tencent.NewCredential(id, key), nil
		}
		return tencent.DefaultProviderChain().GetCredential()
	}
	if a.credCache == nil {
		return load()
	}
	return a.credCache.GetOrLoad(a.credentialKey(), load)
}

func (a *tencentAdapter) search(ctx context.Context, view string, filters map[string][]string, pageToken string, limit int) (provider.Page, error) {
	client, err := a.tencentClient("cloudrc.tencentcloudapi.com", "", tencentResourcesOperation)
	if err != nil {
		return provider.Page{}, err
	}
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	params := map[string]any{"MaxResults": limit}
	if view != "" {
		params["ViewId"] = view
	}
	if pageToken != "" {
		params["NextToken"] = pageToken
	}
	if len(filters) > 0 {
		items := make([]map[string]any, 0, len(filters))
		for key, values := range filters {
			items = append(items, map[string]any{"Key": key, "Values": values, "MatchType": "Equals"})
		}
		params["Filters"] = items
	}
	request := tchttp.NewCommonRequest("cloudrc", "2024-06-06", "SearchResources")
	request.SetContext(ctx)
	if err := request.SetActionParameters(params); err != nil {
		return provider.Page{}, err
	}
	response := tchttp.NewCommonResponse()
	if err := client.Send(request, response); err != nil {
		return provider.Page{}, &provider.Error{Code: "tencent_api_error", Operation: tencentResourcesOperation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "requestlimit", "timeout")}
	}
	var envelope struct {
		Response struct {
			NextToken string `json:"NextToken"`
			Resources []struct {
				ResourceID    string   `json:"ResourceId"`
				ResourceAlias string   `json:"ResourceAlias"`
				Uin           int64    `json:"Uin"`
				ResourceType  string   `json:"ResourceType"`
				RegionCode    string   `json:"RegionCode"`
				ZoneCode      string   `json:"ZoneCode"`
				PayMode       string   `json:"PayMode"`
				CreateTime    string   `json:"CreateTime"`
				ExpireTime    string   `json:"ExpireTime"`
				PrivateIP     []string `json:"PrivateIpAddress"`
				PublicIP      []string `json:"PublicIpAddress"`
				Tags          []struct {
					Key   string `json:"Key"`
					Value string `json:"Value"`
				} `json:"Tags"`
			} `json:"Resources"`
			Error *struct {
				Code    string `json:"Code"`
				Message string `json:"Message"`
			} `json:"Error"`
		} `json:"Response"`
	}
	if err := json.Unmarshal(response.GetBody(), &envelope); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: tencentResourcesOperation, Message: err.Error()}
	}
	if envelope.Response.Error != nil {
		code := strings.ToLower(envelope.Response.Error.Code)
		return provider.Page{}, &provider.Error{Code: envelope.Response.Error.Code, Operation: tencentResourcesOperation, Message: envelope.Response.Error.Message, Retryable: shared.ContainsAny(code, "requestlimit", "throttl", "internalerror")}
	}
	rows := make([]map[string]any, 0, len(envelope.Response.Resources))
	now := time.Now().UTC()
	for _, resource := range envelope.Response.Resources {
		service := tencentService(resource.ResourceType)
		row := shared.BaseRow(model.ProviderTencent, a.name, resource.ResourceID, resource.ResourceAlias, service, resource.ResourceType, resource.RegionCode, fmt.Sprint(resource.Uin), now)
		row["zone"] = resource.ZoneCode
		tags := map[string]any{}
		for _, tag := range resource.Tags {
			tags[tag.Key] = tag.Value
		}
		row["tags"] = tags
		attrs := row["attributes"].(map[string]any)
		attrs["pay_mode"] = resource.PayMode
		attrs["private_ip_addresses"] = resource.PrivateIP
		attrs["public_ip_addresses"] = resource.PublicIP
		if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", resource.CreateTime, tencentBillingLocation()); err == nil {
			row["created_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		if parsed, err := time.ParseInLocation("2006-01-02 15:04:05", resource.ExpireTime, tencentBillingLocation()); err == nil {
			attrs["expires_at"] = parsed.UTC().Format(time.RFC3339Nano)
		}
		rows = append(rows, row)
	}
	return provider.Page{Rows: rows, NextToken: envelope.Response.NextToken, Scanned: len(rows), Requests: 1}, nil
}

func tencentBillingLocation() *time.Location {
	return time.FixedZone("Asia/Shanghai", 8*60*60)
}

func tencentBillingTime(value time.Time) string {
	return value.In(tencentBillingLocation()).Format("2006-01-02 15:04:05")
}

func tencentService(resourceType string) string {
	parts := strings.Split(resourceType, "::")
	if len(parts) >= 2 && parts[1] != "" {
		return parts[1]
	}
	return "cloudrc"
}
