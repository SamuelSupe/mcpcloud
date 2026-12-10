package volcengine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/volcengine/volcengine-go-sdk/service/resourcecenter"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/credentials"
	"github.com/volcengine/volcengine-go-sdk/volcengine/session"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	volcengineResourcesOperation = "volcengine.resourcecenter.search_resources"
	volcengineMetricsOperation   = "volcengine.cloudmonitor.get_metric_data"
	volcengineCostsOperation     = "volcengine.billing.list_bill_detail"
)

const volcengineSearchPageSize = 100

type volcengineSearchCursor struct {
	Token  string `json:"t,omitempty"`
	Offset int    `json:"o,omitempty"`
}

type volcenginePageCursor struct {
	Operation string `json:"op"`
	ID        string `json:"id"`
	Region    string `json:"r"`
	Page      int64  `json:"p"`
	Offset    int    `json:"o,omitempty"`
}

func encodeVolcenginePageCursor(cursor volcenginePageCursor) string {
	data, _ := json.Marshal(cursor)
	return "p1." + base64.RawURLEncoding.EncodeToString(data)
}

func decodeVolcenginePageCursor(token, operation, id, region string) (int64, int, error) {
	if token == "" {
		return 1, 0, nil
	}
	bad := func() (int64, int, error) {
		return 0, 0, &provider.Error{Code: "invalid_cursor", Operation: operation, Message: "invalid or changed Volcengine pagination cursor"}
	}
	if !strings.HasPrefix(token, "p1.") {
		return bad()
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "p1."))
	var cursor volcenginePageCursor
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &cursor) != nil || cursor.Operation != operation || cursor.ID != id || cursor.Region != region || cursor.Page < 1 || cursor.Page > 1_000_000 || cursor.Offset < 0 || cursor.Offset >= volcengineSearchPageSize {
		return bad()
	}
	return cursor.Page, cursor.Offset, nil
}

func encodeVolcengineSearchCursor(cursor volcengineSearchCursor) string {
	data, _ := json.Marshal(cursor)
	return "v1." + base64.RawURLEncoding.EncodeToString(data)
}

func decodeVolcengineSearchCursor(token string) (volcengineSearchCursor, error) {
	if token == "" {
		return volcengineSearchCursor{}, nil
	}
	if !strings.HasPrefix(token, "v1.") {
		return volcengineSearchCursor{}, fmt.Errorf("unsupported legacy Resource Center cursor")
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, "v1."))
	var cursor volcengineSearchCursor
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &cursor) != nil || cursor.Offset < 0 || cursor.Offset >= volcengineSearchPageSize {
		return volcengineSearchCursor{}, fmt.Errorf("invalid Resource Center cursor")
	}
	return cursor, nil
}

type volcSessionKey struct {
	region, access, secret, token string
}

type volcengineAdapter struct {
	name         string
	profile      config.Profile
	router       *providerkit.NativeRouter
	sessionCache *providerkit.KeyedCache[volcSessionKey, *session.Session]
}

func newVolcengineAdapter(name string, p config.Profile) *volcengineAdapter {
	a := &volcengineAdapter{
		name:         name,
		profile:      p,
		sessionCache: providerkit.NewKeyedCache[volcSessionKey, *session.Session](32, 60*time.Second),
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderVolcengine, func(name string, p config.Profile) (provider.Adapter, error) {
		return newVolcengineAdapter(name, p), nil
	})
}

func (a *volcengineAdapter) Provider() model.Provider { return model.ProviderVolcengine }

func (a *volcengineAdapter) Profile() string { return a.name }

func (a *volcengineAdapter) Capabilities() []provider.Capability {
	c := shared.Capabilities(model.ProviderVolcengine, volcengineResourcesOperation, volcengineMetricsOperation, volcengineCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append(c[i].Operations, volcengineIAMRolePoliciesOperation, volcengineIAMPolicyOperation)
		}
		if c[i].Source == model.SourceNetworkRules && !shared.GroupRulesConfigured(a.profile, "vpc") {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !shared.StorageAccessAllowed(a.profile, "tos")) {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceResources {
			c[i].Operations = append(c[i].Operations, volcengineVKEInventoryOperationNames()...)
			c[i].Operations = append(c[i].Operations, volcengineNetworkDetailOperationNames()...)
		}
		if c[i].Source == model.SourceMetrics && len(a.profile.Scopes.Accounts) != 1 {
			c[i].Status = "not_configured"
			c[i].Notes = "requires exactly one scopes.accounts entry because CloudMonitor does not select a target account"
		}
	}
	return c
}

func (a *volcengineAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *volcengineAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(48)
	r.Register(shared.Operation(volcengineResourcesOperation, model.ProviderVolcengine, "resourcecenter", "Search Volcengine Resource Center", map[string]any{"resource_type": map[string]any{"type": "string"}, "resource_id": map[string]any{"type": "string"}, "region": map[string]any{"type": "string"}, "service": map[string]any{"type": "string"}, "project_name": map[string]any{"type": "string"}}), a.readResourceCenter)
	r.RegisterAll(shared.RegionalDiskOperations(a.Provider()), a.readRegionalDisk)
	r.Register(shared.Operation(provider.VolcengineSecurityGroupRulesOperation, model.ProviderVolcengine, "vpc", "Read all rules for one Volcengine VPC security group. Returns one provider response", shared.DetailParameters("security_group_id")), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		target, err := shared.NewGroupRuleTarget(a, a.profile, "vpc", provider.VolcengineSecurityGroupRulesOperation, req.Region, nil)
		if err != nil {
			return provider.Page{}, err
		}
		return target.Native(ctx, req, false, a.openGroupRules)
	})
	shared.RegisterProductOperations(r, model.ProviderVolcengine, "resourcecenter", func(ctx context.Context, req provider.NativeRequest, _ shared.NativeProductSpec) (provider.Page, error) {
		req.Operation = volcengineResourcesOperation
		return a.readResourceCenter(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderVolcengine, a.describeECSInstance)
	shared.RegisterDeepDetailOperations(r, model.ProviderVolcengine, a.readDeepDetail)
	r.RegisterAll(volcengineVKEInventoryOperations(), a.readVKEInventory)
	storage := shared.Operation(provider.VolcengineBucketAccessOperation, model.ProviderVolcengine, "tos", "Verify an owned TOS bucket and read ACL, policy and default encryption evidence", shared.DetailParameters("bucket_name"))
	storage.RequestsPerRead = tosAccessRequests
	r.Register(storage, a.readTOSAccess)
	r.Register(shared.ObjectACLOperation(a.Provider()), a.readTOSObjectACL)
	r.Register(shared.TosAnonymousPolicySpec(), a.evaluateTOSAnonymousPolicy)
	r.Register(shared.RegionalAuditOperation(a.Provider()), a.readVolcengineAudit)
	r.Register(shared.RegionalDatabaseSecurityOperation(a.Provider()), a.readDatabaseSecurity)
	r.RegisterMany(volcengineIAMOperations(), a.readIAMEvidence)
	r.RegisterAll(volcengineNetworkDetailOperations(), a.readNetworkDetail)
	return r
}

func (a *volcengineAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *volcengineAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderVolcengine, a.profile, []string{"VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY"})
}

func (a *volcengineAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanTOSAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		target, err := shared.NewGroupRuleTarget(a, a.profile, "vpc", provider.VolcengineSecurityGroupRulesOperation, req.Region, req.Accounts)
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
		return provider.Page{}, shared.UnsupportedSource(req.Source, volcengineResourcesOperation)
	}
	if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, volcengineResourcesOperation, "account"); err != nil {
		return provider.Page{}, err
	}
	filters := map[string][]string{}
	if req.Region != "" && req.Region != "*" {
		filters["Region"] = []string{req.Region}
	}
	page, err := a.search(ctx, filters, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = shared.DomainPage(page, "iam")
	}
	return page, err
}

func (a *volcengineAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *volcengineAdapter) readResourceCenter(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	filters := map[string][]string{}
	for param, key := range map[string]string{"resource_type": "ResourceType", "resource_id": "ResourceID", "region": "Region"} {
		value, err := shared.NativeString(req.Params, param)
		if err != nil {
			return provider.Page{}, err
		}
		if value != "" {
			filters[key] = []string{value}
		}
	}
	// Resource Center is global: the endpoint region does not filter inventory.
	// Honor the native request's region just as Query does, retaining the legacy
	// params.region filter only when it agrees or no exact top-level region exists.
	if req.Region != "" && req.Region != "*" {
		if regions := filters["Region"]; len(regions) > 0 && regions[0] != req.Region {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: "params.region conflicts with top-level region"}
		}
		filters["Region"] = []string{req.Region}
	}
	projectName, err := shared.NativeString(req.Params, "project_name")
	if err != nil {
		return provider.Page{}, err
	}
	service, err := shared.NativeString(req.Params, "service")
	if err != nil {
		return provider.Page{}, err
	}
	page, err := a.search(ctx, filters, req.PageToken, req.Limit)
	if err != nil || (projectName == "" && service == "") {
		return page, err
	}
	rows := make([]map[string]any, 0, len(page.Rows))
	for _, row := range page.Rows {
		attributes, _ := row["attributes"].(map[string]any)
		if projectName != "" {
			if value, _ := attributes["project_name"].(string); value != projectName {
				continue
			}
		}
		if service != "" {
			if value, _ := row["service"].(string); !strings.EqualFold(value, service) {
				continue
			}
		}
		rows = append(rows, row)
	}
	page.Rows = rows
	return page, nil
}

func (a *volcengineAdapter) search(ctx context.Context, filters map[string][]string, pageToken string, limit int) (provider.Page, error) {
	region := "cn-beijing"
	if len(a.profile.Regions) > 0 && a.profile.Regions[0] != "*" {
		region = a.profile.Regions[0]
	}
	sess, err := a.session(region, volcengineResourcesOperation)
	if err != nil {
		return provider.Page{}, err
	}
	client := resourcecenter.New(sess)
	cursor, err := decodeVolcengineSearchCursor(pageToken)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: volcengineResourcesOperation, Message: err.Error()}
	}
	if limit <= 0 || limit > volcengineSearchPageSize {
		limit = volcengineSearchPageSize
	}
	max := int32(volcengineSearchPageSize)
	input := &resourcecenter.SearchResourcesInput{MaxResults: &max}
	if cursor.Token != "" {
		input.NextToken = &cursor.Token
	}
	for key, values := range filters {
		k, m := key, "Equals"
		pointers := make([]*string, 0, len(values))
		for _, value := range values {
			value := value
			pointers = append(pointers, &value)
		}
		input.Filter = append(input.Filter, &resourcecenter.FilterForSearchResourcesInput{Key: &k, MatchType: &m, Values: pointers})
	}
	output, err := client.SearchResourcesWithContext(ctx, input)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "volcengine_api_error", Operation: volcengineResourcesOperation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
	}
	providerRows := make([]map[string]any, 0, len(output.Resources))
	now := time.Now().UTC()
	for _, resource := range output.Resources {
		if resource == nil {
			continue
		}
		providerRows = append(providerRows, a.row(resource, now))
	}
	if cursor.Offset >= len(providerRows) && cursor.Offset != 0 {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: volcengineResourcesOperation, Message: "Resource Center cursor offset is outside the provider page"}
	}
	end := min(cursor.Offset+limit, len(providerRows))
	rows := providerRows[cursor.Offset:end]
	next := ""
	providerNext := shared.Deref(output.NextToken)
	if end < len(providerRows) {
		next = encodeVolcengineSearchCursor(volcengineSearchCursor{Token: cursor.Token, Offset: end})
	} else if providerNext != "" {
		if providerNext == cursor.Token {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: volcengineResourcesOperation, Message: "Resource Center returned a repeated pagination cursor"}
		}
		next = encodeVolcengineSearchCursor(volcengineSearchCursor{Token: providerNext})
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

type volcNoopLogger struct{}

func (volcNoopLogger) Log(...interface{})                             {}
func (volcNoopLogger) Debug(...interface{})                           {}
func (volcNoopLogger) DebugByLevel(volc.LogLevelType, ...interface{}) {}
func (volcNoopLogger) SetDebug(*bool)                                 {}
func (volcNoopLogger) SetDebugLogLevel(*volc.LogLevelType)            {}
func (volcNoopLogger) Warn(...interface{})                            {}
func (volcNoopLogger) Error(...interface{})                           {}
func (volcNoopLogger) SetIoWriter(io.Writer)                          {}

func (a *volcengineAdapter) session(region, operation string) (*session.Session, error) {
	key := volcSessionKey{region: region}
	if a.profile.Credential.Source == "env" {
		key.access = shared.EnvValue(a.profile, "VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_ACCESS_KEY_ID")
		key.secret = shared.EnvValue(a.profile, "VOLCENGINE_SECRET_ACCESS_KEY", "VOLCENGINE_SECRET_ACCESS_KEY")
		key.token = shared.EnvValue(a.profile, "VOLCENGINE_SESSION_TOKEN", "VOLCENGINE_SESSION_TOKEN")
		if key.access == "" || key.secret == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: operation, Message: "Volcengine credential environment variables are not set"}
		}
	}
	load := func() (*session.Session, error) {
		cfg := volc.NewConfig().WithRegion(region).WithMaxRetries(0).WithHTTPClient(providerkit.SafeHTTPClient()).WithLogger(volcNoopLogger{})
		if a.profile.Credential.Source == "env" {
			cfg = cfg.WithCredentials(credentials.NewStaticCredentials(key.access, key.secret, key.token))
		}
		sess, err := session.NewSession(cfg)
		if err != nil {
			return nil, &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
		}
		return sess, nil
	}
	if a.sessionCache == nil {
		return load()
	}
	return a.sessionCache.GetOrLoad(key, load)
}

func (a *volcengineAdapter) row(resource *resourcecenter.ResourceForSearchResourcesOutput, observed time.Time) map[string]any {
	id, name, service, nativeType, region, account := "", "", "", "", "", ""
	if resource.ResourceID != nil {
		id = *resource.ResourceID
	}
	if resource.ResourceName != nil {
		name = *resource.ResourceName
	}
	if resource.Service != nil {
		service = *resource.Service
	}
	if name == "" && strings.EqualFold(service, "tos") {
		// Resource Center returns the bucket name in ResourceID and leaves
		// ResourceName and its type fields empty for TOS buckets.
		name = id
	}
	if resource.TypeName != nil {
		nativeType = *resource.TypeName
	} else if resource.ResourceType != nil {
		nativeType = *resource.ResourceType
	}
	if resource.Region != nil {
		region = *resource.Region
	}
	if resource.AccountID != nil {
		account = strconv.FormatInt(*resource.AccountID, 10)
	}
	row := shared.BaseRow(model.ProviderVolcengine, a.name, id, name, service, nativeType, region, account, observed)
	tags := map[string]any{}
	for _, tag := range resource.Tags {
		if tag != nil && tag.Key != nil && tag.Value != nil {
			tags[*tag.Key] = *tag.Value
		}
	}
	row["tags"] = tags
	attrs := row["attributes"].(map[string]any)
	attrs["project_name"] = shared.Deref(resource.ProjectName)
	attrs["public_ip_addresses"] = stringPointers(resource.PublicIpAddress)
	attrs["private_ip_addresses"] = stringPointers(resource.PrivateIpAddress)
	if resource.CreateTime != nil {
		for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, *resource.CreateTime); err == nil {
				row["created_at"] = parsed.UTC().Format(time.RFC3339Nano)
				break
			}
		}
	}
	return row
}

func stringPointers(values []*string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value != nil {
			out = append(out, *value)
		}
	}
	return out
}
