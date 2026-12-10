package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
)

func ObjectACLOperation(cloud model.Provider) provider.Operation {
	switch cloud {
	case model.ProviderAWS:
		params := DetailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source address for evaluating direct anonymous GetObject policy"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		op := Operation(provider.AWSObjectACLOperation, cloud, "s3", "Read S3 object ACL and ownership and optionally evaluate the named anonymous source against the bucket policy", params)
		op.RequestsPerRead = 7
		return OperationEvidence(op, "s3:GetBucketLocation s3:GetObjectAcl s3:GetBucketOwnershipControls s3:GetBucketPolicy s3:GetAccountPublicAccessBlock s3:GetBucketPublicAccessBlock", "attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.object_ownership attributes.policy_decision attributes.anonymous_read attributes.evidence")
	case model.ProviderAzure:
		op := Operation(provider.AzurePathACLOperation, cloud, "microsoft.storage", "Read the access and default ACLs for one Data Lake Storage file or directory", DetailParameters("subscription_id", "resource_group", "account", "filesystem", "object_key"))
		op.RequestsPerRead = 2
		return OperationEvidence(op, "Microsoft.Storage/storageAccounts/read Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", "attributes.hierarchical_namespace_enabled attributes.access_acl attributes.default_acl attributes.evidence")
	case model.ProviderAlibaba:
		params := DetailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source IP for a direct anonymous GetObject"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		params["source_vpc"] = map[string]any{"type": "string", "description": "Optional network context: public or one exact vpc-* ID"}
		op := Operation(provider.AlibabaObjectACLOperation, cloud, "oss", "Read an owned OSS object ACL and optionally evaluate direct anonymous read configuration", params)
		op.RequestsPerRead = 6
		return OperationEvidence(op, "oss:ListBuckets oss:GetObjectAcl oss:GetBucketAcl oss:GetBucketPolicy oss:GetBucketPublicAccessBlock oss:GetPublicAccessBlock", "attributes.object_acl attributes.acl_source attributes.acl_anonymous_read attributes.acl_anonymous_write attributes.policy_decision attributes.bucket_public_access_block attributes.account_public_access_block attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	case model.ProviderTencent:
		params := DetailParameters("bucket", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Source IP for a direct anonymous GetObject configuration check"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip: http or https"}
		op := Operation(provider.TencentObjectACLOperation, cloud, "cos", "Read the object ACL and optionally evaluate an anonymous COS GetObject request", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return OperationEvidence(op, "cos:GetBucketACL cos:GetBucketLocation cos:GetObjectACL cos:GetBucketPolicy", "attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.acl_source attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.evidence")
	case model.ProviderHuawei:
		params := DetailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Source IP for a direct anonymous GetObject configuration check"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip: http or https"}
		params["source_vpc"] = map[string]any{"type": "string", "description": "Optional initiating VPC UUID for OBS StringEquals or StringNotEquals"}
		params["source_vpce"] = map[string]any{"type": "string", "description": "Optional VPC endpoint UUID for the same anonymous request"}
		op := Operation(provider.HuaweiObjectACLOperation, cloud, "obs", "Read one OBS object ACL and optionally evaluate anonymous GetObject against bucket policy and public access block", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return OperationEvidence(op, "obs:bucket:ListAllMyBuckets obs:object:GetObjectAcl obs:object:GetObjectVersionAcl obs:bucket:GetBucketAcl obs:bucket:GetBucketPolicy obs:bucket:GetBucketPublicAccessBlock obs:bucket:GetBucketPolicyStatus", "attributes.object_acl_inherits_bucket attributes.acl_anonymous_read attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.evidence")
	case model.ProviderVolcengine:
		params := DetailParameters("bucket_name", "object_key")
		params["client_ip"] = map[string]any{"type": "string", "description": "Optional source IP for a direct anonymous GetObject"}
		params["transport"] = map[string]any{"type": "string", "description": "Required with client_ip. Use http or https"}
		params["network_plane"] = TosPublicNetworkParameter()
		op := Operation(provider.VolcengineObjectACLOperation, cloud, "tos", "Read TOS object ACL and optionally evaluate the named anonymous source against the bucket policy", params)
		op.RequestsPerRead = 4
		return OperationEvidence(op, "tos:ListBuckets tos:GetObjectAcl tos:GetBucketACL tos:GetBucketPolicy", "attributes.acl_source attributes.acl_anonymous_read attributes.policy_decision attributes.bucket_configuration_allows_anonymous_read attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	default:
		params := DetailParameters("project_id", "bucket", "object_key")
		params["access_check"] = map[string]any{"type": "string", "description": "anonymous_read checks bucket and managed folder IAM and public access prevention. anonymous_read_with_deny also checks IAM deny policies on allowed ancestors. anonymous_read_with_hierarchy additionally reads inherited allow policies and bound role definitions"}
		op := Operation(provider.GCPObjectACLOperation, cloud, "storage", "Read object ACLs and optionally check direct anonymous read configuration for one object", params)
		op.RequestsPerRead = 3
		op.CollectsProviderPages = true
		return OperationEvidence(op, "resourcemanager.projects.get storage.buckets.get storage.objects.getIamPolicy storage.buckets.getIamPolicy storage.managedFolders.getIamPolicy orgpolicy.policies.get iam.denypolicies.list iam.denypolicies.get storage.buckets.listEffectiveTags resourcemanager.folders.getIamPolicy resourcemanager.organizations.getIamPolicy iam.roles.get", "attributes.inherited_iam_allows_anonymous_read attributes.inherited_iam_allow_scope attributes.acl_anonymous_read attributes.acl_authenticated_public_read attributes.uniform_bucket_level_access attributes.iam_deny_scope attributes.managed_folder_configuration_allows_anonymous_read attributes.managed_folder_policies_observed attributes.bucket_configuration_allows_anonymous_read attributes.public_access_blocked attributes.anonymous_read attributes.anonymous_read_denial_reason attributes.evidence")
	}
}

func ObjectACLKey(req provider.NativeRequest, op provider.Operation) (string, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return "", DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return "", &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "object evidence returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return "", &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient budget for object evidence"}
	}
	key, err := NativeLiteral(req.Params, "object_key")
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
