package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	cos "github.com/tencentyun/cos-go-sdk-v5"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func cosFolderACLSpec() provider.Operation {
	op := operation(provider.TencentFolderACLChainOperation, model.ProviderTencent, "cos", "Read one parent folder ACL per page for an exact object key, starting with the closest parent", detailParameters("bucket", "object_key"))
	op.RequestsPerRead = 3
	return operationEvidence(op, "cos:GetBucketACL cos:GetBucketLocation cos:GetObjectACL", "attributes.acl_anonymous_read attributes.canned_acl attributes.evidence")
}

func (a *tencentAdapter) readCOSFolderACLChain(ctx context.Context, original provider.NativeRequest) (provider.Page, error) {
	op := cosFolderACLSpec()
	req := original
	req.PageToken = ""
	key, err := objectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := nativeLiteral(req.Params, "bucket")
	if !tencentCOSBucketPattern.MatchString(name) || len(name) > 63 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact COS bucket name with APPID"}
	}
	account, err := storageBucketAccount(a.profile, "cos", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := networkRuleCursor{Profile: a.name, Operation: op.Name, Region: region, Scope: account + "/" + name + "/" + key}
	offset, err := cursor.decode(original.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	level := 0
	if offset != "" {
		level, err = strconv.Atoi(offset)
		if err != nil || level < 1 || level > len(key) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "invalid COS folder level"}
		}
	}
	path := strings.TrimSuffix(key, "/")
	for i := 0; i <= level; i++ {
		index := strings.LastIndexByte(path, '/')
		if index <= 0 {
			if level == 0 {
				return provider.Page{}, nil
			}
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "cursor is past the last COS parent folder"}
		}
		path = path[:index]
	}
	folder := path + "/"
	bucket, page, err := a.openCOSOwnedACLRead(ctx, req, op)
	if err != nil {
		return page, err
	}
	if strings.LastIndexByte(path, '/') > 0 {
		page.NextToken = cursor.encode(strconv.Itoa(level + 1))
	}
	id := "cos://" + bucket.name + "/" + folder
	row := newDeepDetailRow(a.Provider(), a.name, id, folder, "cos", "QCS::COS::Folder", "storage", "directory", region, account)
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"folder_acl": "unavailable", "effective_access": "not_collected"}
	attrs["evidence"] = state
	page.Rows, page.Scanned = []map[string]any{row}, 1
	page.Requests++
	acl, response, err := bucket.client.Object.GetACL(ctx, folder)
	if err != nil {
		var upstream *cos.ErrorResponse
		if errors.As(err, &upstream) && upstream.Response != nil && upstream.Response.StatusCode == http.StatusNotFound && upstream.Code == "NoSuchKey" {
			state["folder_acl"] = "not_configured"
		} else {
			page.Incomplete = storageAccessIssue(op.Name, id, "could not read COS parent folder ACL", cosStorageError(ctx, op.Name, err))
			state["folder_acl"] = storageEvidenceState(page.Incomplete)
		}
		return page, nil
	}
	if acl == nil || acl.Owner == nil || acl.Owner.ID != bucket.owner {
		return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: id, Message: "COS folder ACL owner is outside the configured account"}
	}
	anonymous := false
	for _, grant := range acl.AccessControlList {
		if grant.Grantee == nil || grant.Permission == "" {
			page.Incomplete = storageAccessIssue(op.Name, id, "COS returned an incomplete folder ACL grant", invalidDatabaseResponse(op.Name, "incomplete grant"))
			return page, nil
		}
		anonymous = anonymous || (grant.Permission == "READ" || grant.Permission == "FULL_CONTROL") && cosPublicGrantee(grant.Grantee)
	}
	if response != nil {
		switch value := response.Header.Get("x-cos-acl"); value {
		case "default", "private", "public-read", "public-read-write", "authenticated-read", "bucket-owner-read", "bucket-owner-full-control":
			attrs["canned_acl"] = value
		}
	}
	attrs["acl_anonymous_read"], state["folder_acl"] = anonymous, "collected"
	return page, nil
}

func (a *tencentAdapter) collectCOSAnonymous(ctx context.Context, req provider.NativeRequest, page *provider.Page, attrs map[string]any, b cosOwnedACLRead, key string, access tosAnonymousContext, acl *cos.ACLXml, response *cos.Response) {
	state := attrs["evidence"].(map[string]any)
	if err := collectObjectRequestBudget(page, req); err != nil {
		objectRequestIssue(page, req, state, "policy", err)
		return
	}
	policy, resp, err := b.client.Bucket.GetPolicy(ctx)
	var api *cos.ErrorResponse
	decision := "no_match"
	if err != nil && !(errors.As(err, &api) && resp != nil && resp.StatusCode == 404 && api.Code == "NoSuchBucketPolicy") {
		objectRequestIssue(page, req, state, "policy", cosStorageError(ctx, req.Operation, err))
		return
	}
	if err == nil {
		if policy == nil || policy.Statement == nil {
			objectRequestIssue(page, req, state, "policy", invalidDatabaseResponse(req.Operation, "invalid COS policy"))
			return
		}
		statements := make([]storagePolicyStatement, 0, len(policy.Statement))
		for _, s := range policy.Statement {
			principal, _ := json.Marshal(s.Principal)
			statements = append(statements, storagePolicyStatement{Effect: s.Effect, Principal: principal, Action: s.Action, Resource: s.Resource, Condition: s.Condition})
		}
		appid := b.name[strings.LastIndexByte(b.name, '-')+1:]
		target := "qcs::cos:" + b.region + ":uid/" + appid + ":" + b.name + "/" + key
		decision = evaluateStoragePolicy(statements, func(st storagePolicyStatement) tosPolicyMatch {
			return matchObjectRequestPolicy(model.ProviderTencent, st, target, access, nil)
		})
	}
	state["policy"] = "collected"
	attrs["policy_decision"] = decision
	if decision == "explicit_deny" || decision == "allows" || decision == "unknown" {
		recordObjectRequestDecision(attrs, decision, false, false)
		return
	}
	source := "object"
	path := strings.TrimSuffix(key, "/")
	for {
		if acl == nil || acl.Owner == nil || acl.Owner.ID != b.owner {
			objectRequestIssue(page, req, state, "acl_grant", &provider.Error{Code: "scope_not_allowed"})
			return
		}
		inherit := len(acl.AccessControlList) == 0
		if response != nil && response.Header.Get("x-cos-acl") == "default" {
			inherit = true
		}
		if !inherit || source == "bucket" {
			public := false
			for _, g := range acl.AccessControlList {
				if g.Grantee == nil || g.Permission == "" {
					objectRequestIssue(page, req, state, "acl_grant", invalidDatabaseResponse(req.Operation, "invalid COS ACL grant"))
					return
				}
				public = public || cosPublicGrantee(g.Grantee) && (g.Permission == "READ" || g.Permission == "FULL_CONTROL")
			}
			attrs["acl_source"], state["acl_grant"] = source, "collected"
			recordObjectRequestDecision(attrs, decision, public, true)
			return
		}
		i := strings.LastIndexByte(path, '/')
		if i < 0 {
			source, acl, response = "bucket", b.bucketACL, nil
			continue
		}
		path = path[:i]
		if err := collectObjectRequestBudget(page, req); err != nil {
			objectRequestIssue(page, req, state, "acl_grant", err)
			return
		}
		source = "folder"
		acl, response, err = b.client.Object.GetACL(ctx, path+"/")
		if errors.As(err, &api) && response != nil && response.StatusCode == http.StatusNotFound && api.Code == "NoSuchKey" {
			acl = &cos.ACLXml{Owner: b.bucketACL.Owner}
			continue
		}
		if err != nil {
			objectRequestIssue(page, req, state, "acl_grant", cosStorageError(ctx, req.Operation, err))
			return
		}
	}
}
