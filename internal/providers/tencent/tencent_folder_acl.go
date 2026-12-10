package tencent

import (
	"context"
	"errors"
	cos "github.com/tencentyun/cos-go-sdk-v5"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strconv"
	"strings"
)

func cosFolderACLSpec() provider.Operation {
	op := shared.Operation(provider.TencentFolderACLChainOperation, model.ProviderTencent, "cos", "Read one parent folder ACL per page for an exact object key, starting with the closest parent", shared.DetailParameters("bucket", "object_key"))
	op.RequestsPerRead = 3
	return shared.OperationEvidence(op, "cos:GetBucketACL cos:GetBucketLocation cos:GetObjectACL", "attributes.acl_anonymous_read attributes.canned_acl attributes.evidence")
}

func (a *tencentAdapter) readCOSFolderACLChain(ctx context.Context, original provider.NativeRequest) (provider.Page, error) {
	op := cosFolderACLSpec()
	req := original
	req.PageToken = ""
	key, err := shared.ObjectACLKey(req, op)
	if err != nil {
		return provider.Page{}, err
	}
	name, _ := shared.NativeLiteral(req.Params, "bucket")
	if !tencentCOSBucketPattern.MatchString(name) || len(name) > 63 {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one exact COS bucket name with APPID"}
	}
	account, err := shared.StorageBucketAccount(a.profile, "cos", op.Name, nil)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := shared.NetworkRuleCursor{Profile: a.name, Operation: op.Name, Region: region, Scope: account + "/" + name + "/" + key}
	offset, err := cursor.Decode(original.PageToken)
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
		page.NextToken = cursor.Encode(strconv.Itoa(level + 1))
	}
	id := "cos://" + bucket.name + "/" + folder
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, folder, "cos", "QCS::COS::Folder", "storage", "directory", region, account)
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
			page.Incomplete = shared.StorageAccessIssue(op.Name, id, "could not read COS parent folder ACL", cosStorageError(ctx, op.Name, err))
			state["folder_acl"] = shared.StorageEvidenceState(page.Incomplete)
		}
		return page, nil
	}
	if acl == nil || acl.Owner == nil || acl.Owner.ID != bucket.owner {
		return provider.Page{Requests: page.Requests}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, ResourceID: id, Message: "COS folder ACL owner is outside the configured account"}
	}
	anonymous := false
	for _, grant := range acl.AccessControlList {
		if grant.Grantee == nil || grant.Permission == "" {
			page.Incomplete = shared.StorageAccessIssue(op.Name, id, "COS returned an incomplete folder ACL grant", shared.InvalidDatabaseResponse(op.Name, "incomplete grant"))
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

func (a *tencentAdapter) collectCOSAnonymous(ctx context.Context, req provider.NativeRequest, page *provider.Page, attrs map[string]any, b cosOwnedACLRead, key string, access shared.TosAnonymousContext, acl *cos.ACLXml, response *cos.Response) {
	state := attrs["evidence"].(map[string]any)
	if err := shared.CollectObjectRequestBudget(page, req); err != nil {
		shared.ObjectRequestIssue(page, req, state, "policy", err)
		return
	}
	statements, configured, status, malformed, err := cosFetchBucketPolicy(ctx, b.client, b.httpClient)
	var api *cos.ErrorResponse
	decision := "no_match"
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		} else {
			err = shared.StorageHTTPError(req.Operation, "COS storage metadata request failed", status)
		}
		shared.ObjectRequestIssue(page, req, state, "policy", err)
		return
	}
	if configured {
		if malformed {
			shared.ObjectRequestIssue(page, req, state, "policy", shared.InvalidDatabaseResponse(req.Operation, "invalid COS policy"))
			return
		}
		appid := b.name[strings.LastIndexByte(b.name, '-')+1:]
		target := "qcs::cos:" + b.region + ":uid/" + appid + ":" + b.name + "/" + key
		decision = shared.EvaluateStoragePolicy(statements, func(st shared.StoragePolicyStatement) shared.TosPolicyMatch {
			return shared.MatchObjectRequestPolicy(model.ProviderTencent, st, target, access, nil)
		})
	}
	state["policy"] = "collected"
	attrs["policy_decision"] = decision
	if decision == "explicit_deny" || decision == "allows" || decision == "unknown" {
		shared.RecordObjectRequestDecision(attrs, decision, false, false)
		return
	}
	source := "object"
	path := strings.TrimSuffix(key, "/")
	for {
		if acl == nil || acl.Owner == nil || acl.Owner.ID != b.owner {
			shared.ObjectRequestIssue(page, req, state, "acl_grant", &provider.Error{Code: "scope_not_allowed"})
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
					shared.ObjectRequestIssue(page, req, state, "acl_grant", shared.InvalidDatabaseResponse(req.Operation, "invalid COS ACL grant"))
					return
				}
				public = public || cosPublicGrantee(g.Grantee) && (g.Permission == "READ" || g.Permission == "FULL_CONTROL")
			}
			attrs["acl_anonymous_read"] = public
			attrs["acl_source"], state["acl_grant"] = source, "collected"
			shared.RecordObjectRequestDecision(attrs, decision, public, true)
			return
		}
		i := strings.LastIndexByte(path, '/')
		if i < 0 {
			source, acl, response = "bucket", b.bucketACL, nil
			continue
		}
		path = path[:i]
		if err := shared.CollectObjectRequestBudget(page, req); err != nil {
			shared.ObjectRequestIssue(page, req, state, "acl_grant", err)
			return
		}
		source = "folder"
		acl, response, err = b.client.Object.GetACL(ctx, path+"/")
		if errors.As(err, &api) && response != nil && response.StatusCode == http.StatusNotFound && api.Code == "NoSuchKey" {
			acl = &cos.ACLXml{Owner: b.bucketACL.Owner}
			continue
		}
		if err != nil {
			shared.ObjectRequestIssue(page, req, state, "acl_grant", cosStorageError(ctx, req.Operation, err))
			return
		}
	}
}
