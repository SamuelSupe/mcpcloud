package volcengine

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/volcengine/volcengine-go-sdk/service/cloudcontrol"
	"github.com/volcengine/volcengine-go-sdk/service/kms"
	"github.com/volcengine/volcengine-go-sdk/volcengine/session"
	"regexp"
	"slices"
	"strings"
)

func collectVolcengineDiskEncryption(r shared.RegionalDiskRead, ctx context.Context, req provider.NativeRequest, page *provider.Page, row map[string]any, resourceType, directKey string, sess *session.Session, signed volcengineGroupRuleClient) {
	attrs := row["attributes"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	fail := func(err error) {
		page.Incomplete = shared.AuditReadIssue(r.Operation.Name, r.Id, "could not verify EBS encryption through CloudControl", err)
		if _, direct := attrs["encrypted"]; direct {
			evidence["encryption_key_manager"] = shared.StorageEvidenceState(page.Incomplete)
		} else {
			evidence["encrypted"] = shared.StorageEvidenceState(page.Incomplete)
		}
	}
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		fail(&provider.Error{Code: "query_budget_exceeded"})
		return
	}
	page.Requests++
	resource, err := cloudcontrol.New(sess).GetResourceWithContext(ctx, &cloudcontrol.GetResourceInput{
		Identifier: &r.Id, TypeName: &resourceType,
	})
	if err != nil {
		fail(signed.apiError(ctx, err))
		return
	}
	if resource == nil || shared.Deref(resource.TypeName) != resourceType || resource.ResourceDescription == nil ||
		shared.Deref(resource.ResourceDescription.Identifier) != r.Id ||
		(resource.Metadata != nil && resource.Metadata.Region != "" && resource.Metadata.Region != r.Target.Region) {
		fail(r.Target.InvalidResponse("CloudControl returned a different resource type, identity, or region"))
		return
	}
	raw := shared.Deref(resource.ResourceDescription.Properties)
	var fields *struct {
		VolumeId, SnapshotId, KmsKeyId string
		Encrypted                      *bool
	}
	if len(raw) == 0 || len(raw) > 128<<10 || json.Unmarshal([]byte(raw), &fields) != nil || fields == nil {
		fail(r.Target.InvalidResponse("CloudControl did not return valid resource properties"))
		return
	}
	if (r.Kind == "disk" && fields.VolumeId != "" && fields.VolumeId != r.Id) ||
		(r.Kind == "snapshot" && fields.SnapshotId != "" && fields.SnapshotId != r.Id) {
		fail(r.Target.InvalidResponse("CloudControl encryption properties refer to a different resource"))
		return
	}
	if directKey != "" {
		if fields.KmsKeyId != "" && fields.KmsKeyId != directKey {
			fail(r.Target.InvalidResponse("EBS and CloudControl returned conflicting key references"))
			return
		}
		fields.KmsKeyId = directKey
	}
	if direct, ok := attrs["encrypted"].(bool); ok {
		if fields.Encrypted != nil && *fields.Encrypted != direct {
			fail(r.Target.InvalidResponse("EBS and CloudControl returned conflicting encryption flags"))
			return
		}
		fields.Encrypted = &direct
	}
	if fields.Encrypted != nil {
		attrs["encrypted"], evidence["encrypted"] = *fields.Encrypted, "collected"
		if !*fields.Encrypted {
			evidence["encryption_key_manager"] = "not_applicable"
			return
		}
	}
	if fields.Encrypted == nil || fields.KmsKeyId == "" {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			page.Incomplete = shared.AuditReadIssue(r.Operation.Name, r.Id, "could not check the CloudControl encryption schema", &provider.Error{Code: "query_budget_exceeded"})
			evidence["encryption_schema"] = "unavailable"
			return
		}
		page.Requests++
		schema, err := readVolcengineEncryptionSchema(r, ctx, resourceType, sess, signed)
		if err != nil {
			page.Incomplete = shared.AuditReadIssue(r.Operation.Name, r.Id, "could not check the CloudControl encryption schema", err)
			evidence["encryption_schema"] = shared.StorageEvidenceState(page.Incomplete)
			return
		}
		attrs["encryption_schema"], evidence["encryption_schema"] = schema, "collected"
		return
	}
	attrs["encryption_key_reference_present"] = true
	verifyVolcengineEBSKey(r, ctx, req, page, row, fields.KmsKeyId, sess, signed)
}

func verifyVolcengineEBSKey(r shared.RegionalDiskRead, ctx context.Context, req provider.NativeRequest, page *provider.Page, row map[string]any, key string, sess *session.Session, signed volcengineGroupRuleClient) {
	attrs := row["attributes"].(map[string]any)
	evidence := attrs["evidence"].(map[string]any)
	if key == "managed_ebs_key" {
		attrs["encryption_key_manager"], evidence["encryption_key_manager"] = "platform", "collected"
		return
	}
	if !shared.CloudKMSUUID.MatchString(key) {
		return
	}
	r.CollectKeyManager(req, page, row, key, 1, func() (string, int, error) {
		result, err := kms.New(sess).DescribeKeyWithContext(ctx, &kms.DescribeKeyInput{KeyID: &key})
		if err != nil {
			return "", 1, signed.apiError(ctx, err)
		}
		if result == nil || result.Key == nil || shared.Deref(result.Key.ID) != key || shared.Deref(result.Key.KeyName) == "" ||
			(result.Metadata != nil && result.Metadata.Region != "" && result.Metadata.Region != r.Target.Region) {
			return "", 1, r.Target.InvalidResponse("Volcengine KMS did not confirm the bound key and region")
		}
		name := shared.Deref(result.Key.KeyName)
		trn := shared.Deref(result.Key.Trn)
		prefix := "trn:kms:" + r.Target.Region + ":" + r.Target.Account + ":keyrings/"
		path, ok := strings.CutPrefix(trn, prefix)
		ring, keyName, valid := strings.Cut(path, "/keys/")
		if trn != "" && (!ok || !valid || keyName != name || !volcKeyringName.MatchString(ring)) {
			return "", 1, r.Target.InvalidResponse("KMS returned a key outside the bound scope")
		}
		if trn == "" {
			return "", 1, r.Target.InvalidResponse("KMS omitted the keyring reference")
		}
		if req.RequestBudget > 0 && page.Requests+2 > req.RequestBudget {
			return "", 1, &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
		}
		response, err := kms.New(sess).QueryKeyringWithContext(ctx, &kms.QueryKeyringInput{KeyringName: &ring})
		if err != nil {
			return "", 2, signed.apiError(ctx, err)
		}
		if response == nil || response.Keyring == nil || shared.Deref(response.Keyring.TRN) != prefix+ring || shared.Deref(response.Keyring.KeyringName) != ring ||
			(response.Metadata != nil && response.Metadata.Region != "" && response.Metadata.Region != r.Target.Region) {
			return "", 2, r.Target.InvalidResponse("KMS did not confirm the referenced keyring")
		}
		switch t := shared.Deref(response.Keyring.KeyringType); t {
		case "CustomKeyring":
			attrs["encryption_keyring_type"] = t
			return "customer", 2, nil
		case "ManagedKeyring":
			attrs["encryption_keyring_type"] = t
			return "platform", 2, nil
		case "ServiceKeyring":
			attrs["encryption_keyring_type"] = t
			if name == "managed_ebs_key" {
				return "platform", 2, nil
			}
		}
		return "", 2, nil
	})
}

func readVolcengineEncryptionSchema(r shared.RegionalDiskRead, ctx context.Context, resourceType string, sess *session.Session, signed volcengineGroupRuleClient) (map[string]string, error) {
	result, err := cloudcontrol.New(sess).DescribeResourceTypeWithContext(ctx, &cloudcontrol.DescribeResourceTypeInput{TypeName: &resourceType})
	if err != nil {
		return nil, signed.apiError(ctx, err)
	}
	if result == nil || shared.Deref(result.TypeName) != resourceType ||
		(result.Metadata != nil && result.Metadata.Region != "" && result.Metadata.Region != r.Target.Region) {
		return nil, r.Target.InvalidResponse("CloudControl returned a different schema type or region")
	}
	var schema struct {
		TypeName            string
		WriteOnlyProperties []string
		Properties          map[string]struct{ Type string }
	}
	raw, err := json.Marshal(result.Schema)
	if err != nil || len(raw) > 256<<10 || json.Unmarshal(raw, &schema) != nil || schema.TypeName != resourceType || schema.Properties == nil {
		return nil, r.Target.InvalidResponse("CloudControl returned an invalid resource type schema")
	}
	column := func(name, expectedType string) string {
		property, present := schema.Properties[name]
		switch {
		case !present:
			return "not_declared"
		case slices.Contains(schema.WriteOnlyProperties, "/properties/"+name):
			return "write_only"
		case property.Type != expectedType:
			return "type_mismatch"
		default:
			return "readable"
		}
	}
	return map[string]string{"encrypted": column("Encrypted", "boolean"), "kms_key_reference": column("KmsKeyId", "string")}, nil
}

var volcKeyringName = regexp.MustCompile(`^[A-Za-z0-9_-]{2,31}$`)
