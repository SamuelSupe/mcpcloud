package providers

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func objectACLOperation(cloud model.Provider) provider.Operation {
	switch cloud {
	case model.ProviderAWS:
		params := detailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source address for evaluating direct anonymous GetObject policy"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		op := operation(provider.AWSObjectACLOperation, cloud, "s3", "Read S3 object ACL and ownership and optionally evaluate the named anonymous source against the bucket policy", params)
		op.RequestsPerRead = 7
		return operationEvidence(op, "s3:GetBucketLocation s3:GetObjectAcl s3:GetBucketOwnershipControls s3:GetBucketPolicy s3:GetAccountPublicAccessBlock s3:GetBucketPublicAccessBlock", "attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.object_ownership attributes.policy_decision attributes.anonymous_read attributes.evidence")
	case model.ProviderAzure:
		op := operation(provider.AzurePathACLOperation, cloud, "microsoft.storage", "Read the access and default ACLs for one Data Lake Storage file or directory", detailParameters("subscription_id", "resource_group", "account", "filesystem", "object_key"))
		op.RequestsPerRead = 2
		return operationEvidence(op, "Microsoft.Storage/storageAccounts/read Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "attributes.hierarchical_namespace_enabled attributes.access_acl attributes.default_acl attributes.evidence")
	case model.ProviderAlibaba:
		params := detailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source IP for a direct anonymous GetObject"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		params["source_vpc"] = map[string]any{"type": "string", "description": "Optional network context: public or one exact vpc-* ID"}
		op := operation(provider.AlibabaObjectACLOperation, cloud, "oss", "Read an owned OSS object ACL and optionally evaluate direct anonymous read configuration", params)
		op.RequestsPerRead = 6
		return operationEvidence(op, "oss:ListBuckets oss:GetObjectAcl oss:GetBucketAcl oss:GetBucketPolicy oss:GetBucketPublicAccessBlock oss:GetPublicAccessBlock", "attributes.object_acl attributes.acl_source attributes.acl_anonymous_read attributes.acl_anonymous_write attributes.policy_decision attributes.bucket_public_access_block attributes.account_public_access_block attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	case model.ProviderTencent:
		params := detailParameters("bucket", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Source IP for a direct anonymous GetObject configuration check"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip: http or https"}
		op := operation(provider.TencentObjectACLOperation, cloud, "cos", "Read the object ACL and optionally evaluate an anonymous COS GetObject request", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return operationEvidence(op, "cos:GetBucketACL cos:GetBucketLocation cos:GetObjectACL cos:GetBucketPolicy", "attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.acl_source attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.evidence")
	case model.ProviderHuawei:
		params := detailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Source IP for a direct anonymous GetObject configuration check"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip: http or https"}
		params["source_vpc"] = map[string]any{"type": "string", "description": "Optional initiating VPC UUID for OBS StringEquals or StringNotEquals"}
		params["source_vpce"] = map[string]any{"type": "string", "description": "Optional VPC endpoint UUID for the same anonymous request"}
		op := operation(provider.HuaweiObjectACLOperation, cloud, "obs", "Read one OBS object ACL and optionally evaluate anonymous GetObject against bucket policy and public access block", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return operationEvidence(op, "obs:bucket:ListAllMyBuckets obs:object:GetObjectAcl obs:object:GetObjectVersionAcl obs:bucket:GetBucketAcl obs:bucket:GetBucketPolicy obs:bucket:GetBucketPublicAccessBlock obs:bucket:GetBucketPolicyStatus", "attributes.object_acl_inherits_bucket attributes.acl_anonymous_read attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.evidence")
	case model.ProviderVolcengine:
		params := detailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source IP for a direct anonymous GetObject"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		params["network_plane"] = tosPublicNetworkParameter()
		op := operation(provider.VolcengineObjectACLOperation, cloud, "tos", "Read TOS object ACL and optionally evaluate the named anonymous source against the bucket policy", params)
		op.RequestsPerRead = 4
		return operationEvidence(op, "tos:ListBuckets tos:GetObjectAcl tos:GetBucketACL tos:GetBucketPolicy", "attributes.acl_source attributes.acl_anonymous_read attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	default:
		params := detailParameters("project_id", "bucket", "object_key")
		params["access_check"] = map[string]any{"type": "string", "description": "anonymous_read checks bucket and managed folder IAM and public access prevention. anonymous_read_with_deny also checks IAM deny policies on allowed ancestors. anonymous_read_with_hierarchy additionally reads inherited allow policies and bound role definitions"}
		op := operation(provider.GCPObjectACLOperation, cloud, "storage", "Read object ACLs and optionally check direct anonymous read configuration for one object", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return operationEvidence(op, "resourcemanager.projects.get storage.buckets.get storage.objects.getIamPolicy storage.buckets.getIamPolicy storage.managedFolders.getIamPolicy orgpolicy.policies.get iam.denypolicies.list iam.denypolicies.get storage.buckets.listEffectiveTags resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy iam.roles.get", "attributes.inherited_iam_allows_anonymous_read attributes.inherited_iam_allow_scope attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.uniform_bucket_level_access attributes.iam_deny_scope attributes.managed_folder_configuration_allows_anonymous_read attributes.managed_folder_policies_observed attributes.bucket_configuration_allows_anonymous_read attributes.public_access_blocked attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	}
}

func (a *alibabaAdapter) readOSSObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := objectACLOperation(a.Provider())
	op.RequestsPerRead = 3
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := ossAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := nativeLiteral(req.Params, "bucket_name")
	if !ossBucketPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact OSS bucket name"}
	}
	account, err := a.ossAccessAccount(op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	if !ossRegionPattern.MatchString(region) {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "expected one exact OSS region"}
	}
	credentials, err := a.ossAccessCredentials(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	client := ossAccessClient(credentials, region)
	page := provider.Page{Requests: 1}
	buckets, err := ossListOwnedBuckets(ctx, client, account, op.Name, &oss.ListBucketsRequest{Prefix: &name, MaxKeys: 1000})
	if err != nil {
		return page, err
	}
	owned := false
	for _, bucket := range buckets.Buckets {
		if oss.ToString(bucket.Name) == name && ossBucketRegion(bucket) == region {
			owned = true
			break
		}
	}
	if !owned {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: name, Message: "OSS did not confirm the bucket in the configured account and region"}
	}
	page.Requests++
	result, err := client.GetObjectAcl(ctx, &oss.GetObjectAclRequest{Bucket: &name, Key: &key})
	if err != nil {
		return page, ossStorageError(ctx, op.Name, err)
	}
	if result.Owner == nil || oss.ToString(result.Owner.ID) != account {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "OSS object ACL owner does not match the configured account"}
	}
	mode := oss.ToString(result.ACL)
	if mode != "default" && mode != "private" && mode != "public-read" && mode != "public-read-write" {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "OSS did not return a supported object ACL"}
	}
	id := "oss://" + name + "/" + key
	row := newDeepDetailRow(a.Provider(), a.name, id, key, "oss", "ACS::OSS::Object", "storage", "object", region, account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"object_acl": "collected", "acl_grant": "unavailable", "effective_access": "not_collected"}
	attrs["object_acl"], attrs["evidence"] = mode, evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	source := "object"
	if mode == "default" {
		source = "bucket"
		page.Requests++
		acl, err := client.GetBucketAcl(ctx, &oss.GetBucketAclRequest{Bucket: &name})
		if err != nil {
			page.Incomplete = storageAccessIssue(op.Name, id, "could not read the inherited OSS bucket ACL", ossStorageError(ctx, op.Name, err))
			evidence["acl_grant"] = storageEvidenceState(page.Incomplete)
		} else if acl.Owner == nil || oss.ToString(acl.Owner.ID) != account {
			return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "OSS bucket ACL owner does not match the configured account"}
		} else {
			mode = oss.ToString(acl.ACL)
			if mode != "private" && mode != "public-read" && mode != "public-read-write" {
				page.Incomplete = storageAccessIssue(op.Name, id, "OSS did not return a supported bucket ACL", nil)
			}
		}
	}
	if page.Incomplete == nil {
		attrs["acl_source"], evidence["acl_grant"] = source, "collected"
		attrs["acl_anonymous_read"], attrs["acl_anonymous_write"] = mode != "private", mode == "public-read-write"
	}
	if access.ip.IsValid() {
		collectOSSObjectAccess(ctx, &page, req, row, client, account, name, key, access)
	}
	return page, nil
}

func objectACLKey(req provider.NativeRequest, op provider.Operation) (string, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return "", deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return "", &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "object evidence returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return "", &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient budget for object evidence"}
	}
	key, err := nativeLiteral(req.Params, "object_key")
	if err != nil || key == "" || strings.Contains(key, "\\") {
		return "", &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact object key"}
	}
	// Reject segments that HTTP intermediaries might resolve to a different resource.
	for _, segment := range strings.Split(key, "/") {
		if segment == "." || segment == ".." {
			return "", &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "object key contains an ambiguous path segment"}
		}
	}
	return key, nil
}

func (a *awsAdapter) readObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := objectACLOperation(a.Provider())
	op.RequestsPerRead = 4
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	var source netip.Addr
	var secure bool
	_, hasIP := req.Params["client_ip"]
	_, hasTransport := req.Params["transport"]
	if hasIP || hasTransport {
		address, _ := nativeLiteral(req.Params, "client_ip")
		transport, _ := nativeLiteral(req.Params, "transport")
		source, err = netip.ParseAddr(address)
		if err != nil || source.Zone() != "" || (transport != "https" && transport != "http") {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "client_ip and http or https transport are required together"}
		}
		source, secure = source.Unmap(), transport == "https"
	}
	bucket, _ := nativeLiteral(req.Params, "bucket_name")
	if !awsStorageBucketName.MatchString(bucket) || strings.HasSuffix(bucket, "-s3alias") || strings.HasSuffix(bucket, "--x-s3") || strings.HasSuffix(bucket, "--ol-s3") || strings.HasSuffix(bucket, ".mrap") || strings.HasSuffix(bucket, "--table-s3") {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a general-purpose S3 bucket name"}
	}
	region, account, err := a.awsStorageScope(req.Region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	identity, err := awsCallerIdentity(ctx, cfg, account, op.Name)
	if err != nil {
		return page, err
	}
	client := s3.NewFromConfig(cfg)
	page.Requests++
	location, err := client.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "S3 bucket location", err)
	}
	actual := string(location.LocationConstraint)
	switch actual {
	case "":
		actual = "us-east-1"
	case "EU":
		actual = "eu-west-1"
	}
	if actual != region {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "bucket region does not match the requested region"}
	}
	page.Requests++
	acl, err := client.GetObjectAcl(ctx, &s3.GetObjectAclInput{Bucket: &bucket, Key: &key, ExpectedBucketOwner: &account})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "S3 object ACL", err)
	}
	if acl.Owner == nil {
		return page, &provider.Error{Code: "invalid_provider_response", Operation: op.Name, Message: "S3 did not report the object ACL owner"}
	}
	id := "s3://" + bucket + "/" + key
	row := newDeepDetailRow(a.Provider(), a.name, id, key, "s3", "AWS::S3::Object", "storage", "object", region, account)
	attrs := row["attributes"].(map[string]any)
	anonymous, authenticated := false, false
	for _, grant := range acl.Grants {
		if grant.Grantee == nil || grant.Grantee.URI == nil || (grant.Permission != types.PermissionRead && grant.Permission != types.PermissionFullControl) {
			continue
		}
		switch *grant.Grantee.URI {
		case "http://acs.amazonaws.com/groups/global/AllUsers":
			anonymous = true
		case "http://acs.amazonaws.com/groups/global/AuthenticatedUsers":
			authenticated = true
		}
	}
	attrs["acl_anonymous_read"], attrs["acl_authenticated_public_read"] = anonymous, authenticated
	evidence := map[string]any{"object_acl": "collected", "object_ownership": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	page.Requests++
	ownership, err := client.GetBucketOwnershipControls(ctx, &s3.GetBucketOwnershipControlsInput{Bucket: &bucket, ExpectedBucketOwner: &account})
	if err != nil {
		if awsS3OptionalConfigurationError(err, "OwnershipControlsNotFoundError") {
			evidence["object_ownership"] = "not_configured"
		} else {
			upstream := awsReadError(ctx, op.Name, "S3 Object Ownership", err)
			evidence["object_ownership"] = storageEvidenceState(upstream)
			page.Incomplete = storageAccessIssue(op.Name, id, "could not read object ownership settings", upstream)
		}
	} else if ownership.OwnershipControls != nil && len(ownership.OwnershipControls.Rules) == 1 {
		mode := ownership.OwnershipControls.Rules[0].ObjectOwnership
		switch mode {
		case types.ObjectOwnershipBucketOwnerEnforced, types.ObjectOwnershipBucketOwnerPreferred, types.ObjectOwnershipObjectWriter:
			attrs["object_ownership"], evidence["object_ownership"] = string(mode), "collected"
			if mode == types.ObjectOwnershipBucketOwnerEnforced {
				evidence["object_acl_applicability"] = "not_applicable"
			}
		}
	}
	if source.IsValid() {
		collectAWSObjectPolicy(ctx, req, &page, row, cfg, deref(identity.Arn), account, bucket, key, source, secure)
	}
	return page, nil
}

func (a *gcpAdapter) readObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := objectACLOperation(a.Provider())
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	check, requested := req.Params["access_check"]
	if requested && check != "anonymous_read" && check != "anonymous_read_with_deny" && check != "anonymous_read_with_hierarchy" {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "access_check must be anonymous_read, anonymous_read_with_deny or anonymous_read_with_hierarchy"}
	}
	if !storageAccessAllowed(a.profile, "storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow storage"}
	}
	project, _ := nativeLiteral(req.Params, "project_id")
	name, _ := nativeLiteral(req.Params, "bucket")
	if !validGCPIdentifier(project) || !gcpStorageBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact project and bucket"}
	}
	if _, err := a.scope("projects/" + project); err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var owner struct{ ProjectID, ProjectNumber string }
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, "https://cloudresourcemanager.googleapis.com/v1/projects/"+url.PathEscape(project), nil, op.Name, &owner); err != nil {
		return page, err
	}
	page.Requests++
	endpoint := gcpStorageBucketsURL + "/" + url.PathEscape(name)
	var bucket gcpAccessBucket
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"?"+url.Values{"fields": {gcpAccessBucketFields}}.Encode(), nil, op.Name, &bucket); err != nil {
		return page, err
	}
	if !gcpAuditNumericID(owner.ProjectNumber) || (owner.ProjectID != "" && owner.ProjectID != project && owner.ProjectNumber != project) || bucket.ProjectNumber != owner.ProjectNumber || bucket.Name != name {
		return page, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "bucket is outside the configured project"}
	}
	region, err := verifyDetailRegion(storageRegion(bucket.Location), req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return page, err
	}
	id := "gs://" + name + "/" + key
	row := newDeepDetailRow(a.Provider(), a.name, id, key, "storage", "storage.googleapis.com/Object", "storage", "object", region, project)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"object_acl": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = evidence
	page.Rows, page.Scanned = []map[string]any{row}, 1
	collectGCPObjectACL(ctx, client, op.Name, endpoint, key, id, bucket, &page, attrs, evidence)
	if requested {
		collectGCPObjectPublicRead(ctx, client, req, project, endpoint, key, id, bucket, &page, attrs, evidence)
		if (check == "anonymous_read_with_deny" || check == "anonymous_read_with_hierarchy") && attrs["anonymous_read"] != false {
			a.collectObjectDeny(ctx, client, req, project, bucket.ProjectNumber, id, bucket.Name, region, &page, attrs, evidence)
		}
	}
	return page, nil
}

func collectGCPObjectACL(ctx context.Context, client *http.Client, op, endpoint, key, id string, bucket gcpAccessBucket, page *provider.Page, attrs, evidence map[string]any) {
	if enabled := bucket.IAMConfiguration.UniformBucketLevelAccess.Enabled; enabled != nil {
		attrs["uniform_bucket_level_access"] = *enabled
		if *enabled {
			evidence["object_acl"] = "not_applicable"
			return
		}
	}
	page.Requests++
	var acl struct {
		Kind  string
		Items []gcpStorageACL
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint+"/o/"+url.PathEscape(key)+"/acl?"+url.Values{"fields": {"kind,items(entity,role)"}}.Encode(), nil, op, &acl); err != nil {
		page.Incomplete = storageAccessIssue(op, id, "could not read object ACL", err)
		evidence["object_acl"] = storageEvidenceState(page.Incomplete)
		return
	}
	if acl.Items == nil && acl.Kind != "storage#objectAccessControls" {
		page.Incomplete = storageAccessIssue(op, id, "Cloud Storage omitted the object ACL list", nil)
		return
	}
	anonymous, authenticated := false, false
	for _, entry := range acl.Items {
		if entry.Role != "READER" && entry.Role != "OWNER" {
			continue
		}
		anonymous = anonymous || entry.Entity == "allUsers"
		authenticated = authenticated || entry.Entity == "allAuthenticatedUsers"
	}
	attrs["acl_anonymous_read"], attrs["acl_authenticated_public_read"], evidence["object_acl"] = anonymous, authenticated, "collected"
}
