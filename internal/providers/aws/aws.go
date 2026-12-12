package aws

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/resourceexplorer2"
	"github.com/aws/aws-sdk-go-v2/service/resourceexplorer2/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"os"
	"regexp"
	"strings"
	"time"
)

const (
	awsInventoryOperation = "aws.resourceexplorer.search"
	awsMetricsOperation   = "aws.cloudwatch.get_metric_data"
	awsCostsOperation     = "aws.costexplorer.get_cost_and_usage"
)

var awsAccountPattern = regexp.MustCompile(`^[0-9]{12}$`)

var awsRegionPattern = regexp.MustCompile(`^[a-z0-9-]{3,64}$`)

type awsCfgKey struct {
	region   string
	endpoint string
	access   string
	secret   string
	token    string
}

type awsSTSKey struct {
	region   string
	account  string
	endpoint string
	access   string
	secret   string
	token    string
}

type awsAdapter struct {
	name     string
	profile  config.Profile
	router   *providerkit.NativeRouter
	cfgCache *providerkit.KeyedCache[awsCfgKey, awsbase.Config]
	stsCache *providerkit.KeyedCache[awsSTSKey, *sts.GetCallerIdentityOutput]
}

const awsSTSVerificationTTL = 30 * time.Second

func newAWSAdapter(name string, p config.Profile) *awsAdapter {
	a := &awsAdapter{
		name:     name,
		profile:  p,
		cfgCache: providerkit.NewKeyedCache[awsCfgKey, awsbase.Config](32, 0),
		stsCache: providerkit.NewKeyedCache[awsSTSKey, *sts.GetCallerIdentityOutput](16, awsSTSVerificationTTL),
	}
	a.router = a.buildRouter()
	return a
}

func init() {
	provider.RegisterFactory(model.ProviderAWS, func(name string, p config.Profile) (provider.Adapter, error) {
		for _, account := range p.Scopes.Accounts {
			if !awsAccountPattern.MatchString(account) {
				return nil, fmt.Errorf("AWS account scopes must be 12-digit account IDs")
			}
		}
		for _, region := range p.Regions {
			if region != "*" && !awsRegionPattern.MatchString(region) {
				return nil, fmt.Errorf("AWS regions must be exact region identifiers")
			}
		}
		return newAWSAdapter(name, p), nil
	})
}

func (a *awsAdapter) Provider() model.Provider { return model.ProviderAWS }

func (a *awsAdapter) Profile() string { return a.name }

func (a *awsAdapter) Capabilities() []provider.Capability {
	result := shared.Capabilities(model.ProviderAWS, awsInventoryOperation, awsMetricsOperation, awsCostsOperation, a.profile)
	for i := range result {
		if result[i].Source == model.SourceNetworkRules && (len(a.profile.Scopes.Accounts) != 1 || !a.allowsNetworkRules()) {
			result[i].Status = "not_configured"
		}
		if result[i].Source == model.SourceStorageAccess && (len(a.profile.Scopes.Accounts) != 1 || !shared.StorageAccessAllowed(a.profile, "s3")) {
			result[i].Status = "not_configured"
		}
		if result[i].Source == model.SourceDatabasePosture && (len(a.profile.Scopes.Accounts) != 1 || !shared.DatabasePostureAllowed(a.profile, "rds")) {
			result[i].Status = "not_configured"
		}
	}
	return result
}

func (a *awsAdapter) ensureRouter() *providerkit.NativeRouter {
	if a.router != nil {
		return a.router
	}
	return a.buildRouter()
}

func (a *awsAdapter) buildRouter() *providerkit.NativeRouter {
	r := providerkit.NewNativeRouter(48)
	r.Register(shared.Operation(awsInventoryOperation, model.ProviderAWS, "resourceexplorer2", "List indexed AWS resources using exact service and resource type filters", map[string]any{
		"service":       map[string]any{"type": "string"},
		"resource_type": map[string]any{"type": "string"},
	}), a.readInventory)
	shared.RegisterProductOperations(r, model.ProviderAWS, "resourceexplorer2", func(ctx context.Context, req provider.NativeRequest, product shared.NativeProductSpec) (provider.Page, error) {
		req.Operation = awsInventoryOperation
		if product.Source == model.SourceIAM {
			req.Params = map[string]any{"service": "iam"}
		}
		return a.readInventory(ctx, req)
	})
	shared.RegisterInstanceDetailOperations(r, model.ProviderAWS, a.describeInstance)
	r.RegisterMany(awsDirectOperations(), a.readDirectInventory)
	r.RegisterMany(awsAssetPostureOperations(), a.readAssetPosture)
	r.RegisterMany(awsIAMEvidenceOperations(), func(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
		if req.Operation == awsIAMSimulationOperation {
			return a.readIAMSimulation(ctx, req)
		}
		return a.readIAMEvidence(ctx, req, op)
	})
	r.Register(shared.AwsRDSTLSOperationSpec(), a.readRDSTLSParameters)
	r.Register(awsRDSInstanceTLSOperation(), a.readRDSInstanceTLS)
	r.Register(shared.AwsRDSBackupEventsSpec(), a.readRDSBackupEvents)
	r.Register(shared.AwsTrailEvidenceOperation(), a.readTrailEvidence)
	r.Register(awsInterfaceRoutingOperation(), a.readInterfaceRouting)
	r.Register(awsSubnetACLOperation(), a.readSubnetACL)
	r.Register(awsStoredReachabilitySpec(), a.readStoredReachability)
	for _, op := range awsStorageOperations() {
		op := op
		if op.Name == provider.AWSObjectACLOperation {
			r.Register(op, a.readObjectACL)
		} else {
			r.Register(op, a.readAWSStorageAccess)
		}
	}
	r.Register(shared.Operation(provider.AWSSecurityGroupRulesOperation, model.ProviderAWS, "ec2", "List normalized regional security group rules (page size 5–1000)", map[string]any{}), func(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
		if len(req.Params) != 0 {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: "this operation accepts no parameters"}
		}
		if req.Limit == 0 {
			req.Limit = 100
		}
		return a.readSecurityGroupRules(ctx, req.Region, req.PageToken, req.Limit, req.RequestBudget)
	})
	shared.RegisterDeepDetailOperations(r, model.ProviderAWS, a.readDeepDetail)
	return r
}

func (a *awsAdapter) Operations() []provider.Operation {
	return a.ensureRouter().Operations()
}

func (a *awsAdapter) Readiness(context.Context) model.ProfileStatus {
	return shared.Readiness(a.name, model.ProviderAWS, a.profile, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"})
}

func (a *awsAdapter) Query(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	if req.Source == model.SourceAuditPosture {
		return a.queryAuditPosture(ctx, req)
	}
	if req.Source == model.SourceDatabasePosture {
		return a.listRDSPosture(ctx, req)
	}
	if req.Source == model.SourceStorageAccess {
		return a.scanAWSStorageAccess(ctx, req)
	}
	if req.Source == model.SourceNetworkRules {
		if _, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, provider.AWSSecurityGroupRulesOperation, "account"); err != nil {
			return provider.Page{}, err
		}
		return a.readSecurityGroupRules(ctx, req.Region, req.PageToken, max(5, req.Limit), req.RequestBudget)
	}
	if req.Source == model.SourceMetrics {
		return a.queryMetrics(ctx, req)
	}
	if req.Source == model.SourceCosts {
		return a.queryCosts(ctx, req)
	}
	if req.Source != model.SourceResources && req.Source != model.SourceIAM {
		return provider.Page{}, shared.UnsupportedSource(req.Source, awsInventoryOperation)
	}
	accounts, err := shared.RestrictValues(a.profile.Scopes.Accounts, req.Accounts, awsInventoryOperation, "account")
	if err != nil {
		return provider.Page{}, err
	}
	for _, account := range accounts {
		if !awsAccountPattern.MatchString(account) {
			return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: awsInventoryOperation, Message: "AWS account scopes must be 12-digit account IDs"}
		}
	}
	query := "*"
	if req.Source == model.SourceIAM {
		query += " service:iam"
	}
	if req.Region != "" && req.Region != "*" {
		if !awsRegionPattern.MatchString(req.Region) {
			return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: awsInventoryOperation, Message: "AWS region is invalid"}
		}
		query += " region:" + req.Region
	}
	if len(accounts) > 0 {
		query += " accountid:" + strings.Join(accounts, "|")
	}
	page, err := a.search(ctx, req.Region, query, req.PageToken, req.Limit)
	if req.Source == model.SourceIAM {
		page = shared.DomainPage(page, "iam")
	}
	return page, err
}

func (a *awsAdapter) NativeRead(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	return shared.DispatchNative(ctx, a.ensureRouter(), req)
}

func (a *awsAdapter) readInventory(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	service, err := shared.NativeIdentifier(req.Params, "service")
	if err != nil {
		return provider.Page{}, err
	}
	resourceType, err := shared.NativeIdentifier(req.Params, "resource_type")
	if err != nil {
		return provider.Page{}, err
	}
	query := "*"
	if service != "" {
		query += " service:" + service
	}
	if resourceType != "" {
		query += " resourcetype:" + resourceType
	}
	if req.Region != "" && req.Region != "*" {
		if !awsRegionPattern.MatchString(req.Region) {
			return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: awsInventoryOperation, Message: "AWS region is invalid"}
		}
		query += " region:" + req.Region
	}
	if len(a.profile.Scopes.Accounts) > 0 {
		query += " accountid:" + strings.Join(a.profile.Scopes.Accounts, "|")
	}
	return a.search(ctx, req.Region, query, req.PageToken, req.Limit)
}

func (a *awsAdapter) search(ctx context.Context, region, query, pageToken string, limit int) (provider.Page, error) {
	if region == "" || region == "*" {
		if len(a.profile.Regions) > 0 && a.profile.Regions[0] != "*" {
			region = a.profile.Regions[0]
		} else {
			region = "us-east-1"
		}
	}
	cfg, err := a.sdkConfig(ctx, region, awsInventoryOperation)
	if err != nil {
		return provider.Page{}, err
	}
	client := resourceexplorer2.NewFromConfig(cfg)
	max := int32(limit)
	if max <= 0 || max > 1000 {
		max = 100
	}
	input := &resourceexplorer2.SearchInput{QueryString: &query, MaxResults: &max}
	if pageToken != "" {
		input.NextToken = &pageToken
	}
	output, err := client.Search(ctx, input)
	if err != nil {
		return provider.Page{}, classifyAWSError(err)
	}
	now := time.Now().UTC()
	rows := make([]map[string]any, 0, len(output.Resources))
	for _, resource := range output.Resources {
		rows = append(rows, a.awsRow(resource, now))
	}
	next := ""
	if output.NextToken != nil {
		next = *output.NextToken
	}
	page := provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}
	if output.Count != nil && output.Count.Complete != nil && !*output.Count.Complete {
		page.Incomplete = &provider.Error{
			Code: "upstream_result_limit", Operation: awsInventoryOperation,
			Message: "AWS Resource Explorer reached its 1,000-result limit. Narrow the account and region, use native resource-type filters, or use direct product inventory.",
		}
	}
	return page, nil
}

func (a *awsAdapter) sdkConfig(ctx context.Context, region, operation string) (awsbase.Config, error) {
	key := awsCfgKey{
		region:   region,
		endpoint: os.Getenv("AWS_ENDPOINT_URL") + "|" + os.Getenv("AWS_ENDPOINT_URL_STS"),
	}
	if a.profile.Credential.Source == "env" {
		key.access = shared.EnvValue(a.profile, "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID")
		key.secret = shared.EnvValue(a.profile, "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")
		key.token = shared.EnvValue(a.profile, "AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN")
		if key.access == "" || key.secret == "" {
			return awsbase.Config{}, &provider.Error{Code: "missing_credentials", Operation: operation, Message: "AWS credential environment variables are not set"}
		}
	}
	load := func(loadCtx context.Context) (awsbase.Config, error) {
		options := []func(*awsconfig.LoadOptions) error{awsconfig.WithRegion(region), awsconfig.WithRetryMaxAttempts(1)}
		if a.profile.Credential.Source == "profile" && a.profile.Credential.Profile != "" {
			options = append(options, awsconfig.WithSharedConfigProfile(a.profile.Credential.Profile))
		}
		if a.profile.Credential.Source == "env" {
			options = append(options, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(key.access, key.secret, key.token)))
		}
		cfg, err := awsconfig.LoadDefaultConfig(loadCtx, options...)
		if err != nil {
			return awsbase.Config{}, &provider.Error{Code: "authentication_error", Operation: operation, Message: err.Error()}
		}
		if a.profile.Credential.RoleARN != "" {
			assumeRole := stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), a.profile.Credential.RoleARN)
			cfg.Credentials = awsbase.NewCredentialsCache(assumeRole)
		}
		return cfg, nil
	}
	if a.cfgCache == nil {
		return load(ctx)
	}
	cfg, _, err := a.cfgCache.GetOrLoadContext(ctx, key, load)
	return cfg, err
}

func (a *awsAdapter) verifyCallerAccount(ctx context.Context, cfg awsbase.Config, account, op string) (*sts.GetCallerIdentityOutput, int, error) {
	if a.stsCache == nil {
		id, err := awsCallerIdentity(ctx, cfg, account, op)
		return id, 1, err
	}
	key := awsSTSKey{
		region:   cfg.Region,
		account:  account,
		endpoint: os.Getenv("AWS_ENDPOINT_URL_STS") + "|" + os.Getenv("AWS_ENDPOINT_URL"),
	}
	if a.profile.Credential.Source == "env" {
		key.access = shared.EnvValue(a.profile, "AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID")
		key.secret = shared.EnvValue(a.profile, "AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY")
		key.token = shared.EnvValue(a.profile, "AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN")
	}
	id, hit, err := a.stsCache.GetOrLoadContext(ctx, key, func(loadCtx context.Context) (*sts.GetCallerIdentityOutput, error) {
		return awsCallerIdentity(loadCtx, cfg, account, op)
	})
	if hit {
		return id, 0, err
	}
	return id, 1, err
}

func (a *awsAdapter) awsVerifiedConfig(ctx context.Context, account, region, op string) (awsbase.Config, provider.Page, error) {
	cfg, err := a.sdkConfig(ctx, region, op)
	if err != nil {
		return awsbase.Config{}, provider.Page{}, err
	}
	_, stsReqs, err := a.verifyCallerAccount(ctx, cfg, account, op)
	page := provider.Page{Requests: stsReqs}
	if err != nil {
		return awsbase.Config{}, page, err
	}
	return cfg, page, nil
}

func (a *awsAdapter) awsVerifiedSession(ctx context.Context, reqRegion, op string) (string, string, awsbase.Config, provider.Page, error) {
	account, region, err := shared.ResolveDetailScope(a.profile, reqRegion, op)
	if err != nil {
		return "", "", awsbase.Config{}, provider.Page{}, err
	}
	cfg, page, err := a.awsVerifiedConfig(ctx, account, region, op)
	return account, region, cfg, page, err
}

func (a *awsAdapter) awsRow(resource types.Resource, observed time.Time) map[string]any {
	id, name, service, nativeType, region, account := "", "", "", "", "", ""
	if resource.Arn != nil {
		id = *resource.Arn
		name = shared.LastName(id)
	}
	if resource.Service != nil {
		service = *resource.Service
	}
	if resource.CfnResourceType != nil && strings.TrimSpace(*resource.CfnResourceType) != "" {
		nativeType = *resource.CfnResourceType
	} else if resource.ResourceType != nil {
		nativeType = *resource.ResourceType
	}
	if resource.Region != nil {
		region = *resource.Region
	}
	if resource.OwningAccountId != nil {
		account = *resource.OwningAccountId
	}
	if resource.LastReportedAt != nil {
		observed = *resource.LastReportedAt
	}
	row := shared.BaseRow(model.ProviderAWS, a.name, id, name, service, nativeType, region, account, observed)
	native := row["native"].(map[string]any)
	native["arn"] = id
	native["cfn_resource_type"] = nativeType
	return row
}

func classifyAWSError(err error) error {
	message := err.Error()
	retryable := strings.Contains(strings.ToLower(message), "throttl") || strings.Contains(strings.ToLower(message), "timeout")
	return &provider.Error{Code: "aws_api_error", Operation: awsInventoryOperation, Message: fmt.Sprint(message), Retryable: retryable}
}
