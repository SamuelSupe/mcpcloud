package huawei

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
)

type obsACLDocument struct {
	XMLName   xml.Name `xml:"AccessControlPolicy"`
	Owner     string   `xml:"Owner>ID"`
	Delivered *bool
	Grants    []struct {
		Group      string `xml:"Grantee>Canned"`
		Permission string
		Delivered  *bool
	} `xml:"AccessControlList>Grant"`
}

func (a *huaweiAdapter) readOBSObjectACL(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := shared.ObjectACLOperation(a.Provider())
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := shared.TosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	for _, field := range []string{"source_vpc", "source_vpce"} {
		if id, supplied := req.Params[field].(string); supplied && (!shared.ObsNetworkID.MatchString(id) || !access.Ip.IsValid()) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: field + " requires an exact UUID, client_ip and transport"}
		}
	}
	name, _ := shared.NativeLiteral(req.Params, "bucket_name")
	if !obsBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact OBS bucket name"}
	}
	if strings.Contains(name, ".") {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: op.Name, Message: "dotted OBS bucket names require a TLS endpoint the adapter cannot verify"}
	}
	account, err := shared.StorageBucketAccount(a.profile, "obs", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	buckets, err := a.ownedOBSBuckets(ctx, account, op.Name)
	if err != nil {
		return page, err
	}
	bucket, err := shared.OwnedStorageBucket(buckets, a.profile.Regions, name, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	if !shared.StorageEndpointRegion.MatchString(bucket.Region) {
		return page, shared.InvalidDatabaseResponse(op.Name, "OBS did not confirm a supported bucket region")
	}
	read := func(object string) (obsACLDocument, error) {
		page.Requests++
		body, _, err := a.readOBSMetadata(ctx, op.Name, bucket, object, "acl", "")
		var result obsACLDocument
		if err != nil {
			return result, err
		}
		if xml.Unmarshal(body, &result) != nil || result.Owner == "" || result.Grants == nil {
			return result, shared.InvalidDatabaseResponse(op.Name, "OBS returned an incomplete ACL document")
		}
		if result.Owner != account {
			return obsACLDocument{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "OBS ACL owner is outside the configured account"}
		}
		return result, nil
	}
	object, err := read(key)
	if err != nil {
		return page, err
	}
	id := "obs://" + name + "/" + key
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, key, "obs", "OBS::Object", "storage", "object", bucket.Region, account)
	row["scope"] = map[string]any{"account_id": account}
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"object_acl": "collected", "acl_grant": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = state
	page.Rows, page.Scanned = []map[string]any{row}, 1
	anonymous := false
	for _, grant := range object.Grants {
		anonymous = anonymous || grant.Group == "Everyone" && (grant.Permission == "READ" || grant.Permission == "FULL_CONTROL")
	}
	attrs["object_acl_anonymous_read"] = anonymous
	assessACL := func() {
		if object.Delivered == nil {
			return
		}
		attrs["object_acl_inherits_bucket"] = *object.Delivered
		if *object.Delivered {
			inherited, err := read("")
			if err != nil {
				page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not verify inherited OBS bucket grants", err)
				state["acl_grant"] = shared.StorageEvidenceState(page.Incomplete)
				return
			}
			unknown := false
			for _, grant := range inherited.Grants {
				if grant.Group == "Everyone" && (grant.Permission == "READ" || grant.Permission == "FULL_CONTROL") {
					unknown = unknown || grant.Delivered == nil
					anonymous = anonymous || grant.Delivered != nil && *grant.Delivered
				}
			}
			if unknown && !anonymous {
				return
			}
		}
		attrs["acl_anonymous_read"], state["acl_grant"] = anonymous, "collected"
	}
	assessACL()
	if access.Ip.IsValid() {
		a.collectOBSAnonymous(ctx, req, &page, attrs, bucket, key, access)
	}
	return page, nil
}

func (a *huaweiAdapter) collectOBSAnonymous(ctx context.Context, req provider.NativeRequest, page *provider.Page, attrs map[string]any, bucket shared.StorageBucket, key string, access shared.TosAnonymousContext) {
	state := attrs["evidence"].(map[string]any)
	read := func(sub string) ([]byte, string, error) {
		if err := shared.CollectObjectRequestBudget(page, req); err != nil {
			return nil, "", err
		}
		return a.readOBSMetadata(ctx, req.Operation, bucket, "", sub, "")
	}
	body, code, err := read("policy")
	decision := "no_match"
	policyPresent := err == nil
	if err != nil && code != "NoSuchBucketPolicy" {
		shared.ObjectRequestIssue(page, req, state, "policy", err)
		return
	}
	if err == nil {
		var policy struct {
			Statement []shared.StoragePolicyStatement
		}
		if json.Unmarshal(body, &policy) != nil || policy.Statement == nil {
			shared.ObjectRequestIssue(page, req, state, "policy", shared.InvalidDatabaseResponse(req.Operation, "invalid OBS policy"))
			return
		}
		decision = shared.EvaluateStoragePolicy(policy.Statement, func(st shared.StoragePolicyStatement) shared.TosPolicyMatch {
			return shared.MatchObjectRequestPolicy(model.ProviderHuawei, st, bucket.Name+"/"+key, access, req.Params)
		})
	}
	state["policy"] = "collected"
	attrs["policy_decision"] = decision
	if decision == "explicit_deny" {
		shared.RecordObjectRequestDecision(attrs, decision, false, false)
		return
	}
	body, code, err = read("publicAccessBlock")
	var block struct {
		XMLName                                 xml.Name `xml:"PublicAccessBlockConfiguration"`
		IgnorePublicAcls, RestrictPublicBuckets *bool
	}
	var ignorePublicAcls, restrictPublicBuckets bool
	switch {
	case code == "NoSuchPublicAccessBlockConfiguration":
		state["public_access_block"] = "not_configured"
	case err == nil && xml.Unmarshal(body, &block) == nil && block.IgnorePublicAcls != nil && block.RestrictPublicBuckets != nil:
		ignorePublicAcls, restrictPublicBuckets = *block.IgnorePublicAcls, *block.RestrictPublicBuckets
		state["public_access_block"] = "collected"
	default:
		if err == nil {
			err = shared.InvalidDatabaseResponse(req.Operation, "incomplete OBS public access block")
		}
		shared.ObjectRequestIssue(page, req, state, "public_access_block", err)
		return
	}
	acl, known := attrs["acl_anonymous_read"].(bool)
	if ignorePublicAcls {
		acl, known = false, true
	}
	if restrictPublicBuckets && policyPresent {
		body, _, err = read("policyStatus")
		var status struct {
			XMLName  xml.Name `xml:"PolicyStatus"`
			IsPublic *bool
		}
		if err == nil && (xml.Unmarshal(body, &status) != nil || status.IsPublic == nil) {
			err = shared.InvalidDatabaseResponse(req.Operation, "missing OBS policy status")
		}
		if err != nil {
			shared.ObjectRequestIssue(page, req, state, "policy_status", err)
			return
		}
		if *status.IsPublic {
			// RestrictPublicBuckets blocks anonymous access granted via public bucket policies,
			// but does NOT suppress public object/bucket ACLs unless IgnorePublicAcls is also true.
			decision = "no_match"
			if known && !acl {
				attrs["anonymous_read"], attrs["anonymous_read_denial_reason"], state["effective_access"] = false, "restricted_public_bucket", "collected"
				return
			}
		}
	}
	shared.RecordObjectRequestDecision(attrs, decision, acl, known)
}
