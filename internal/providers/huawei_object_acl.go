package providers

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"regexp"
	"strings"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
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
	op := objectACLOperation(a.Provider())
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	access, err := tosAnonymousRequestContext(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	for _, field := range []string{"source_vpc", "source_vpce"} {
		if id, supplied := req.Params[field].(string); supplied && (!obsNetworkID.MatchString(id) || !access.ip.IsValid()) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: field + " requires an exact UUID, client_ip and transport"}
		}
	}
	name, _ := nativeLiteral(req.Params, "bucket_name")
	if !obsBucketName.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact OBS bucket name"}
	}
	if strings.Contains(name, ".") {
		return provider.Page{}, &provider.Error{Code: "capability_unavailable", Operation: op.Name, Message: "dotted OBS bucket names require a TLS endpoint the adapter cannot verify"}
	}
	account, err := storageBucketAccount(a.profile, "obs", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	buckets, err := a.ownedOBSBuckets(ctx, account, op.Name)
	if err != nil {
		return page, err
	}
	bucket, err := ownedStorageBucket(buckets, a.profile.Regions, name, req.Region, op.Name)
	if err != nil {
		return page, err
	}
	if !storageEndpointRegion.MatchString(bucket.Region) {
		return page, invalidDatabaseResponse(op.Name, "OBS did not confirm a supported bucket region")
	}
	read := func(object string) (obsACLDocument, error) {
		page.Requests++
		body, _, err := a.readOBSMetadata(ctx, op.Name, bucket, object, "acl", "")
		var result obsACLDocument
		if err != nil {
			return result, err
		}
		if xml.Unmarshal(body, &result) != nil || result.Owner == "" || result.Grants == nil {
			return result, invalidDatabaseResponse(op.Name, "OBS returned an incomplete ACL document")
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
	row := newDeepDetailRow(a.Provider(), a.name, id, key, "obs", "OBS::Object", "storage", "object", bucket.Region, account)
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
				page.Incomplete = storageAccessIssue(op.Name, id, "could not verify inherited OBS bucket grants", err)
				state["acl_grant"] = storageEvidenceState(page.Incomplete)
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
	if access.ip.IsValid() {
		a.collectOBSAnonymous(ctx, req, &page, attrs, bucket, key, access)
	}
	return page, nil
}

var obsNetworkID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)

func matchOBSNetworkCondition(operator string, value any, id string) tosPolicyMatch {
	if id == "" || operator != "stringequals" && operator != "stringnotequals" {
		return tosUnknown
	}
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	if len(values) == 0 {
		return tosUnknown
	}
	match := tosNoMatch
	for _, term := range values {
		s, ok := term.(string)
		if !ok || !obsNetworkID.MatchString(s) {
			return tosUnknown
		}
		if s == id {
			match = tosMatch
		}
	}
	return tosPolicyNegate(match, operator == "stringnotequals")
}

func (a *huaweiAdapter) collectOBSAnonymous(ctx context.Context, req provider.NativeRequest, page *provider.Page, attrs map[string]any, bucket storageBucket, key string, access tosAnonymousContext) {
	state := attrs["evidence"].(map[string]any)
	read := func(sub string) ([]byte, string, error) {
		if err := collectObjectRequestBudget(page, req); err != nil {
			return nil, "", err
		}
		return a.readOBSMetadata(ctx, req.Operation, bucket, "", sub, "")
	}
	body, code, err := read("policy")
	decision := "no_match"
	policyPresent := err == nil
	if err != nil && code != "NoSuchBucketPolicy" {
		objectRequestIssue(page, req, state, "policy", err)
		return
	}
	if err == nil {
		var policy struct{ Statement []storagePolicyStatement }
		if json.Unmarshal(body, &policy) != nil || policy.Statement == nil {
			objectRequestIssue(page, req, state, "policy", invalidDatabaseResponse(req.Operation, "invalid OBS policy"))
			return
		}
		decision = evaluateStoragePolicy(policy.Statement, func(st storagePolicyStatement) tosPolicyMatch {
			return matchObjectRequestPolicy(model.ProviderHuawei, st, bucket.Name+"/"+key, access, req.Params)
		})
	}
	state["policy"] = "collected"
	attrs["policy_decision"] = decision
	if decision == "explicit_deny" {
		recordObjectRequestDecision(attrs, decision, false, false)
		return
	}
	body, _, err = read("publicAccessBlock")
	var block struct {
		XMLName                                 xml.Name `xml:"PublicAccessBlockConfiguration"`
		IgnorePublicAcls, RestrictPublicBuckets *bool
	}
	if err == nil && (xml.Unmarshal(body, &block) != nil || block.IgnorePublicAcls == nil || block.RestrictPublicBuckets == nil) {
		err = invalidDatabaseResponse(req.Operation, "incomplete OBS public access block")
	}
	if err != nil {
		objectRequestIssue(page, req, state, "public_access_block", err)
		return
	}
	state["public_access_block"] = "collected"
	acl, known := attrs["acl_anonymous_read"].(bool)
	if *block.IgnorePublicAcls {
		acl, known = false, true
	}
	if *block.RestrictPublicBuckets && policyPresent {
		body, _, err = read("policyStatus")
		var status struct {
			XMLName  xml.Name `xml:"PolicyStatus"`
			IsPublic *bool
		}
		if err == nil && (xml.Unmarshal(body, &status) != nil || status.IsPublic == nil) {
			err = invalidDatabaseResponse(req.Operation, "missing OBS policy status")
		}
		if err != nil {
			objectRequestIssue(page, req, state, "policy_status", err)
			return
		}
		if *status.IsPublic {
			attrs["anonymous_read"], attrs["anonymous_read_denial_reason"], state["effective_access"] = false, "restricted_public_bucket", "collected"
			return
		}
	}
	recordObjectRequestDecision(attrs, decision, acl, known)
}
