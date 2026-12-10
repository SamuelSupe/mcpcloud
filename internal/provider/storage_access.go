package provider

import "github.com/SamuelSupe/cloudinquire/internal/model"

const AzureStorageAccessOperation = "azure.storage.blob_containers.list_access"
const GCPStorageAccessOperation = "gcp.storage.buckets.list_access"
const GCPBucketAccessOperation = "gcp.storage.buckets.get_access"
const AWSStorageAccessOperation = "aws.s3.scan_access"
const AWSObjectACLOperation = "aws.s3.get_object_acl_evidence"
const GCPObjectACLOperation = "gcp.storage.objects.get_acl_evidence"
const AzurePathACLOperation = "azure.storage.get_path_acl_evidence"
const HuaweiObjectACLOperation = "huawei.obs.get_object_acl_evidence"
const AlibabaObjectACLOperation = "alibaba.oss.get_object_acl_evidence"
const TencentObjectACLOperation = "tencent.cos.get_object_acl_evidence"
const TencentFolderACLChainOperation = "tencent.cos.list_parent_folder_acl_evidence"
const VolcengineAnonymousPolicyOperation = "volcengine.tos.evaluate_anonymous_get_policy"
const VolcengineObjectACLOperation = "volcengine.tos.get_object_acl_evidence"
const AWSBucketAccessOperation = "aws.s3.get_bucket_access"
const AWSAccessPointOperation = "aws.s3control.get_access_point_access"
const AlibabaStorageAccessOperation = "alibaba.oss.scan_access"
const AlibabaBucketAccessOperation = "alibaba.oss.get_bucket_access"
const HuaweiStorageAccessOperation = "huawei.obs.scan_access"
const HuaweiBucketAccessOperation = "huawei.obs.get_bucket_access"
const TencentStorageAccessOperation = "tencent.cos.scan_access"
const TencentBucketAccessOperation = "tencent.cos.get_bucket_access"
const VolcengineStorageAccessOperation = "volcengine.tos.scan_access"
const VolcengineBucketAccessOperation = "volcengine.tos.get_bucket_access"

func StorageAccessCapability(cloud model.Provider) Capability {
	capability := Capability{Provider: cloud, Source: model.SourceStorageAccess, Domains: []string{"storage"}, Kinds: []string{"bucket"}, Status: "unsupported", Notes: "storage access evidence is not yet implemented by this provider"}
	switch cloud {
	case model.ProviderAWS:
		capability.Status = "available"
		capability.Notes = "reads general purpose bucket ACL, public policy status and Block Public Access at bucket/account level, plus regional account-owned access points; requires one account and exact regions"
		capability.Kinds = []string{"bucket", "access_point"}
		capability.QueryOperation = AWSStorageAccessOperation
		capability.Operations = []string{AWSBucketAccessOperation, AWSAccessPointOperation, AWSObjectACLOperation}
		capability.Permissions = []string{"s3:ListAllMyBuckets", "s3:GetBucketAcl", "s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus", "s3:GetAccountPublicAccessBlock", "s3:ListAccessPoints", "s3:GetAccessPoint", "s3:GetAccessPointPolicyStatus"}
		capability.QueryFields = []string{"attributes.acl_anonymous_grant", "attributes.acl_anonymous_list", "attributes.acl_anonymous_write", "attributes.acl_authenticated_public_grant", "attributes.acl_authenticated_public_list", "attributes.acl_authenticated_public_write", "attributes.policy_is_public", "attributes.bucket_public_access_block", "attributes.account_public_access_block", "attributes.effective_public_access_block", "attributes.access_point_public_access_block", "attributes.network_origin", "attributes.bucket_name", "attributes.bucket_account_id", "attributes.cross_account_bucket"}
		for _, scope := range []string{"account", "bucket", "effective", "access_point"} {
			for _, flag := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
				capability.QueryFields = append(capability.QueryFields, "attributes."+scope+"_public_access_block."+flag)
			}
		}
	case model.ProviderAzure:
		capability.Status = "available"
		capability.Notes = "reads Blob container anonymous authorization and parent storage account settings in explicit subscriptions"
		capability.Kinds = []string{"container"}
		capability.QueryOperation = AzureStorageAccessOperation
		capability.Operations = []string{"azure.storage.blob_containers.get", AzurePathACLOperation}
		capability.Permissions = []string{"Microsoft.Storage/storageAccounts/read", "Microsoft.Storage/storageAccounts/blobServices/containers/read"}
		capability.QueryFields = []string{"attributes.container_public_access", "attributes.acl_anonymous_read", "attributes.account_id", "attributes.account_allows_public_access", "attributes.public_network_access", "attributes.network_acls", "attributes.minimum_tls_version", "attributes.unrestricted_public_endpoint_anonymous_read"}
	case model.ProviderAlibaba:
		capability.Status = "available"
		capability.Notes = "reads OSS bucket ACL, policy public status and account/bucket public access block in one configured account"
		capability.QueryOperation = AlibabaStorageAccessOperation
		capability.Operations = []string{AlibabaBucketAccessOperation, AlibabaObjectACLOperation}
		capability.Permissions = []string{"oss:ListBuckets", "oss:GetBucketAcl", "oss:GetBucketPolicyStatus", "oss:GetBucketPublicAccessBlock", "oss:GetPublicAccessBlock"}
		capability.QueryFields = []string{"attributes.bucket_acl", "attributes.acl_anonymous_read", "attributes.acl_anonymous_write", "attributes.policy_is_public", "attributes.bucket_public_access_block", "attributes.account_public_access_block"}
	case model.ProviderGCP:
		capability.Status = "available"
		capability.Notes = "reads bucket ACL and IAM evidence in explicit projects and queries the effective parent public access prevention constraint"
		capability.QueryOperation = GCPStorageAccessOperation
		capability.Operations = []string{GCPBucketAccessOperation, "gcp.storage.buckets.get", GCPObjectACLOperation}
		capability.Permissions = []string{"storage.buckets.list", "storage.buckets.get", "storage.buckets.getIamPolicy", "orgpolicy.policies.get"}
		capability.QueryFields = []string{"attributes.uniform_bucket_level_access", "attributes.public_access_prevention", "attributes.parent_public_access_prevention", "attributes.policy_grants_anonymous", "attributes.policy_grants_authenticated_public", "attributes.policy_anonymous_roles", "attributes.policy_authenticated_public_roles", "attributes.policy_conditional_public", "attributes.acl_anonymous_list", "attributes.acl_anonymous_write"}
	case model.ProviderHuawei:
		capability.Status = "available"
		capability.Notes = "reads standard OBS bucket ACL, policy public status and bucket-level blocking; requires one account (domain ID)"
		capability.QueryOperation = HuaweiStorageAccessOperation
		capability.Operations = []string{HuaweiBucketAccessOperation, HuaweiObjectACLOperation}
		capability.Permissions = []string{"obs:bucket:ListAllMyBuckets", "obs:bucket:GetBucketAcl", "obs:bucket:GetBucketPublicAccessBlock", "obs:bucket:GetBucketPolicyPublicStatus"}
		capability.QueryFields = []string{"attributes.acl_anonymous_grant", "attributes.acl_anonymous_read", "attributes.acl_anonymous_write", "attributes.acl_public_grant_delivered", "attributes.acl_cross_account_grant", "attributes.bucket_public_access_block", "attributes.policy_is_public"}
		for _, flag := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
			capability.QueryFields = append(capability.QueryFields, "attributes.bucket_public_access_block."+flag)
		}
	case model.ProviderTencent:
		capability.Status = "available"
		capability.Notes = "reads COS bucket ACL and policy statements in one account and an exact region; use native-read for a named object's ACL"
		capability.QueryOperation = TencentStorageAccessOperation
		capability.Operations = []string{TencentBucketAccessOperation, TencentObjectACLOperation, TencentFolderACLChainOperation}
		capability.Permissions = []string{"cos:GetService", "cos:GetBucketACL", "cos:GetBucketPolicy"}
		capability.QueryFields = []string{"attributes.acl_all_users_grant", "attributes.acl_authenticated_users_grant", "attributes.acl_anonymous_list", "attributes.acl_anonymous_write", "attributes.acl_cross_account_grant"}
	case model.ProviderVolcengine:
		capability.Status = "available"
		capability.Notes = "reads TOS bucket ACL, policy statements and default encryption in one account; use native-read for a named object's ACL"
		capability.QueryOperation = VolcengineStorageAccessOperation
		capability.Operations = []string{VolcengineBucketAccessOperation, VolcengineObjectACLOperation, VolcengineAnonymousPolicyOperation}
		capability.Permissions = []string{"tos:ListBuckets", "tos:GetBucketACL", "tos:GetBucketPolicy", "tos:GetBucketEncryption"}
		capability.QueryFields = []string{"attributes.acl_anonymous_grant", "attributes.acl_anonymous_read", "attributes.acl_anonymous_list", "attributes.acl_anonymous_write", "attributes.acl_authenticated_users_grant", "attributes.acl_cross_account_grant", "attributes.bucket_acl_delivered", "attributes.server_side_encryption_algorithm", "attributes.evidence.public_access_block"}
	}
	if capability.Status == "available" {
		capability.QueryFields = append([]string{"attributes.access_surface", "attributes.evidence", "attributes.evidence.cross_account_sharing", "attributes.cross_account_sharing.evidence_sources"}, capability.QueryFields...)
		if cloud == model.ProviderTencent || cloud == model.ProviderVolcengine {
			capability.QueryFields = append(capability.QueryFields, "attributes.policy_configured", "attributes.policy_statements", "attributes.policy_has_public_allow", "attributes.policy_has_public_deny", "attributes.policy_has_cross_account_allow")
		} else {
			capability.QueryFields = append(capability.QueryFields, "attributes.anonymous_read", "attributes.anonymous_write", "attributes.public_access_blocked")
		}
	}
	return capability
}

func annotateStorageSharing(row map[string]any) {
	attributes, _ := row["attributes"].(map[string]any)
	if attributes["access_surface"] == nil {
		return
	}
	evidence, _ := attributes["evidence"].(map[string]any)
	if evidence == nil {
		evidence = map[string]any{}
		attributes["evidence"] = evidence
	}
	sources := []string{}
	if attributes["acl_cross_account_grant"] == true {
		sources = append(sources, "bucket_acl_grant")
	}
	if attributes["policy_has_cross_account_allow"] == true {
		sources = append(sources, "bucket_policy_allow")
	}
	if attributes["cross_account_bucket"] == true {
		sources = append(sources, "access_point_bucket_association")
	}
	if len(sources) != 0 {
		attributes["cross_account_sharing"] = map[string]any{"evidence_sources": sources}
		evidence["cross_account_sharing"] = "collected"
	} else {
		evidence["cross_account_sharing"] = "not_collected"
	}
}
