package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/volcengine/volcengine-go-sdk/service/resourcecenter"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	"github.com/volcengine/volcengine-go-sdk/volcengine/credentials"
	"github.com/volcengine/volcengine-go-sdk/volcengine/session"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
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

type volcengineAdapter struct {
	name    string
	profile config.Profile
}

func init() {
	provider.RegisterFactory(model.ProviderVolcengine, func(name string, p config.Profile) (provider.Adapter, error) {
		return &volcengineAdapter{name: name, profile: p}, nil
	})
}
func (a *volcengineAdapter) Provider() model.Provider { return model.ProviderVolcengine }
func (a *volcengineAdapter) Profile() string          { return a.name }
func (a *volcengineAdapter) Capabilities() []provider.Capability {
	c := capabilities(model.ProviderVolcengine, volcengineResourcesOperation, volcengineMetricsOperation, volcengineCostsOperation, a.profile)
	for i := range c {
		if c[i].Source == model.SourceIAM {
			c[i].Operations = append(c[i].Operations, volcengineIAMRolePoliciesOperation, volcengineIAMPolicyOperation)
		}
		if c[i].Source == model.SourceNetworkRules && !groupRulesConfigured(a.profile, "vpc") {
			c[i].Status = "not_configured"
		}
		if c[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !storageAccessAllowed(a.profile, "tos")) {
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
func (a *volcengineAdapter) Operations() []provider.Operation {
	operations := []provider.Operation{operation(volcengineResourcesOperation, model.ProviderVolcengine, "resourcecenter", "Search Volcengine Resource Center", map[string]any{"resource_type": map[string]any{"type": "string"}, "resource_id": map[string]any{"type": "string"}, "region": map[string]any{"type": "string"}, "service": map[string]any{"type": "string"}, "project_name": map[string]any{"type": "string"}})}
	operations = append(operations, regionalDiskOperations(a.Provider())...)
	operations = append(operations, operation(provider.VolcengineSecurityGroupRulesOperation, model.ProviderVolcengine, "vpc", "Read all rules for one Volcengine VPC security group. Returns one provider response", detailParameters("security_group_id")))
	operations = append(operations, nativeProductOperations(model.ProviderVolcengine, "resourcecenter")...)
	operations = append(operations, instanceDetailOperations(model.ProviderVolcengine)...)
	operations = append(operations, deepDetailOperations(model.ProviderVolcengine)...)
	operations = append(operations, volcengineVKEInventoryOperations()...)
	storage := operation(provider.VolcengineBucketAccessOperation, model.ProviderVolcengine, "tos", "Verify an owned TOS bucket and read ACL, policy and default encryption evidence", detailParameters("bucket_name"))
	storage.RequestsPerRead = tosAccessRequests
	operations = append(operations, storage, objectACLOperation(a.Provider()), tosAnonymousPolicySpec())
	operations = append(operations, regionalAuditOperation(a.Provider()), regionalDatabaseSecurityOperation(a.Provider()))
	operations = append(operations, volcengineIAMOperations()...)
	return append(operations, volcengineNetworkDetailOperations()...)
}
func (a *volcengineAdapter) Readiness(context.Context) model.ProfileStatus {
	return readiness(a.name, model.ProviderVolcengine, a.profile, []string{"VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY"})
}
func (a *volcengineAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanTOSAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		target, err := newGroupRuleTarget(a, a.profile, "vpc", provider.VolcengineSecurityGroupRulesOperation, req.Region, req.Accounts)
		if err != nil {
			return provider.Page{}, err
		}
		return target.query(ctx, req, a.openGroupRules)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	if req.Source != model.SourceResources && req.Source != model.SourceIAM {
		return provider.Page{}, unsupportedSource(req.Source, volcengineResourcesOperation)
	}
	if _, err := restrictValues(a.profile.Scopes.Accounts, req.Accounts, volcengineResourcesOperation, "account"); err != nil {
		return provider.Page{}, err
	}
	filters := map[string][]string{}
	if req.Region != "" && req.Region != "*" {
		filters["Region"] = []string{req.Region}
	}
	page, err := a.search(ctx, filters, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = domainPage(page, "iam")
	}
	return page, err
}
func (a *volcengineAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	if req.Operation == volcengineIAMRolePoliciesOperation || req.Operation == volcengineIAMPolicyOperation {
		for _, op := range volcengineIAMOperations() {
			if req.Operation == op.Name {
				return a.readIAMEvidence(ctx, req, op)
			}
		}
	}
	if req.Operation == provider.VolcengineDiskPostureOperation || req.Operation == provider.VolcengineSnapshotPostureOperation {
		return a.readRegionalDisk(ctx, req)
	}
	if req.Operation == provider.VolcengineDatabaseSecurityOperation {
		return a.readDatabaseSecurity(ctx, req)
	}
	if req.Operation == volcengineAuditOperation {
		return a.readVolcengineAudit(ctx, req)
	}
	if req.Operation == provider.VolcengineBucketAccessOperation {
		return a.readTOSAccess(ctx, req)
	}
	if req.Operation == provider.VolcengineObjectACLOperation {
		return a.readTOSObjectACL(ctx, req)
	}
	if req.Operation == provider.VolcengineAnonymousPolicyOperation {
		return a.evaluateTOSAnonymousPolicy(ctx, req)
	}
	if req.Operation == provider.VolcengineSecurityGroupRulesOperation {
		target, err := newGroupRuleTarget(a, a.profile, "vpc", provider.VolcengineSecurityGroupRulesOperation, req.Region, nil)
		if err != nil {
			return provider.Page{}, err
		}
		return target.native(ctx, req, false, a.openGroupRules)
	}
	if detail, ok := instanceDetailFor(model.ProviderVolcengine, req.Operation); ok {
		return a.describeECSInstance(ctx, req, detail)
	}
	if detail, ok := deepDetailFor(model.ProviderVolcengine, req.Operation); ok {
		return a.readDeepDetail(ctx, req, detail)
	}
	if isVolcengineVKEInventoryOperation(req.Operation) {
		return a.readVKEInventory(ctx, req)
	}
	if isVolcengineNetworkDetailOperation(req.Operation) {
		return a.readNetworkDetail(ctx, req)
	}
	product, productRead := nativeProductFor(model.ProviderVolcengine, req.Operation)
	if productRead {
		if err := validateNativeProductRequest(model.ProviderVolcengine, req.Operation, req.Params); err != nil {
			return provider.Page{}, err
		}
		baseRequest := req
		baseRequest.Operation = volcengineResourcesOperation
		page, err := a.NativeRead(ctx, baseRequest)
		return completeNativeProduct(page, err, product, req.Operation)
	}
	if req.Operation != volcengineResourcesOperation {
		return provider.Page{}, &provider.Error{Code: "operation_not_allowed", Operation: req.Operation, Message: "operation is not registered"}
	}
	filters := map[string][]string{}
	for param, key := range map[string]string{"resource_type": "ResourceType", "resource_id": "ResourceID", "region": "Region"} {
		value, err := nativeString(req.Params, param)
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
	projectName, err := nativeString(req.Params, "project_name")
	if err != nil {
		return provider.Page{}, err
	}
	service, err := nativeString(req.Params, "service")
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
		return provider.Page{}, &provider.Error{Code: "volcengine_api_error", Operation: volcengineResourcesOperation, Message: err.Error(), Retryable: containsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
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
	providerNext := deref(output.NextToken)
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

func (a *volcengineAdapter) session(region, operation string) (*session.Session, error) {
	cfg := volc.NewConfig().WithRegion(region).WithMaxRetries(0)
	if a.profile.Credential.Source == "env" {
		access := envValue(a.profile, "VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_ACCESS_KEY_ID")
		secret := envValue(a.profile, "VOLCENGINE_SECRET_ACCESS_KEY", "VOLCENGINE_SECRET_ACCESS_KEY")
		token := envValue(a.profile, "VOLCENGINE_SESSION_TOKEN", "VOLCENGINE_SESSION_TOKEN")
		if access == "" || secret == "" {
			return nil, &provider.Error{Code: "missing_credentials", Operation: operation, Message: "Volcengine credential environment variables are not set"}
		}
		cfg = cfg.WithCredentials(credentials.NewStaticCredentials(access, secret, token))
	}
	sess, err := session.NewSession(cfg)
	if err != nil {
		return nil, &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
	}
	return sess, nil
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
	row := baseRow(model.ProviderVolcengine, a.name, id, name, service, nativeType, region, account, observed)
	tags := map[string]any{}
	for _, tag := range resource.Tags {
		if tag != nil && tag.Key != nil && tag.Value != nil {
			tags[*tag.Key] = *tag.Value
		}
	}
	row["tags"] = tags
	attrs := row["attributes"].(map[string]any)
	attrs["project_name"] = deref(resource.ProjectName)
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
func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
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
