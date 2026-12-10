package shared

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type StoragePolicyValues []string

func (v *StoragePolicyValues) UnmarshalJSON(raw []byte) error {
	if len(raw) > 0 && raw[0] == '"' {
		var one string
		if err := json.Unmarshal(raw, &one); err != nil {
			return err
		}
		*v = []string{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(v))
}

type StoragePolicyStatement struct {
	Principal, NotPrincipal json.RawMessage
	Action, NotAction       StoragePolicyValues
	Resource, NotResource   StoragePolicyValues
	Effect                  string
	Condition               map[string]map[string]any
}

var StoragePolicyIdentifier = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_:./*?-]{0,95}$`)

var StoragePolicyAccountID = regexp.MustCompile(`^[0-9]{1,20}$`)

func HasRawJSONValue(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

func StoragePolicyPrincipals(raw json.RawMessage) ([]string, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, fmt.Errorf("missing bucket policy principal")
	}
	if raw[0] != '{' {
		var values StoragePolicyValues
		err := json.Unmarshal(raw, &values)
		return values, err
	}
	// The provider's principal container can distinguish account and service
	// namespaces. Keep the original kind when interpreting those values.
	var grouped map[string]StoragePolicyValues
	if err := json.Unmarshal(raw, &grouped); err != nil {
		return nil, err
	}
	var values []string
	for kind, members := range grouped {
		if strings.EqualFold(kind, "service") {
			values = append(values, "service")
		} else {
			values = append(values, members...)
		}
	}
	return values, nil
}

func StoragePrincipalAccount(cloud model.Provider, principal string) (string, bool) {
	if principal == "*" || cloud == model.ProviderTencent && strings.EqualFold(principal, "qcs::cam::anyone:anyone") {
		return "", true
	}
	var id string
	switch cloud {
	case model.ProviderTencent:
		if value, ok := strings.CutPrefix(strings.ToLower(principal), "qcs::cam::uin/"); ok {
			id, _, _ = strings.Cut(value, ":")
		}
	case model.ProviderVolcengine:
		if value, ok := strings.CutPrefix(principal, "trn:iam::"); ok {
			id, _, _ = strings.Cut(value, ":")
		} else {
			id = principal
		}
	}
	if !StoragePolicyAccountID.MatchString(id) {
		return "", false
	}
	return id, false
}

func SummarizeStoragePolicy(attrs map[string]any, cloud model.Provider, account string, statements []StoragePolicyStatement, configured bool) error {
	rows := make([]map[string]any, 0, len(statements))
	publicAllow, publicDeny, crossAccountAllow := false, false, false
	for _, statement := range statements {
		effect := strings.ToLower(statement.Effect)
		if effect != "allow" && effect != "deny" {
			return fmt.Errorf("invalid bucket policy effect")
		}
		raw := statement.Principal
		excludedPrincipal := HasRawJSONValue(statement.NotPrincipal)
		if excludedPrincipal {
			if HasRawJSONValue(raw) {
				return fmt.Errorf("bucket policy statement cannot combine Principal and NotPrincipal")
			}
			raw = statement.NotPrincipal
		}
		principals, err := StoragePolicyPrincipals(raw)
		if err != nil || len(principals) == 0 {
			return fmt.Errorf("invalid bucket policy principals")
		}
		ids := []string{}
		public, other, external := false, false, false
		for _, principal := range principals {
			id, all := StoragePrincipalAccount(cloud, principal)
			public = public || all
			if id != "" {
				ids = append(ids, id)
				external = external || id != account
			} else if !all {
				other = true
			}
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
		rawActions := statement.Action
		excludedAction := len(statement.NotAction) > 0
		if excludedAction {
			if len(rawActions) > 0 {
				return fmt.Errorf("bucket policy statement cannot combine Action and NotAction")
			}
			rawActions = statement.NotAction
		}
		if len(rawActions) == 0 {
			return fmt.Errorf("missing bucket policy actions")
		}
		actions := make([]string, 0, len(rawActions))
		for _, action := range rawActions {
			if action != "*" && !StoragePolicyIdentifier.MatchString(action) {
				return fmt.Errorf("invalid bucket policy action")
			}
			actions = append(actions, action)
		}
		slices.Sort(actions)
		conditions := map[string]any{}
		sourceIPs := map[string]any{}
		for op, fields := range statement.Condition {
			if !StoragePolicyIdentifier.MatchString(op) {
				continue
			}
			names := make([]string, 0, len(fields))
			restrictions := map[string]any{}
			for key, raw := range fields {
				if StoragePolicyIdentifier.MatchString(key) {
					names = append(names, key)
					if values := StorageSourceIPs(key, raw); len(values) > 0 {
						restrictions[key] = values
					}
				}
			}
			slices.Sort(names)
			conditions[op] = names
			if len(restrictions) > 0 {
				sourceIPs[op] = restrictions
			}
		}
		rows = append(rows, map[string]any{
			"effect": effect, "actions": slices.Compact(actions), "principal_all_users": public,
			"principal_account_ids": ids, "other_principals": other, "principal_exclusion": excludedPrincipal,
			"action_exclusion": excludedAction, "conditional": len(statement.Condition) != 0, "conditions": conditions, "condition_source_ips": sourceIPs,
		})
		if !excludedPrincipal {
			publicAllow = publicAllow || effect == "allow" && public
			publicDeny = publicDeny || effect == "deny" && public
			crossAccountAllow = crossAccountAllow || effect == "allow" && external
		} else if !public {
			// NotPrincipal excluding specific accounts/users applies to all other principals,
			// including anonymous/public callers and external accounts.
			publicAllow = publicAllow || effect == "allow"
			publicDeny = publicDeny || effect == "deny"
			crossAccountAllow = crossAccountAllow || effect == "allow"
		}
	}
	attrs["policy_configured"], attrs["policy_statements"] = configured, rows
	attrs["policy_has_public_allow"], attrs["policy_has_public_deny"], attrs["policy_has_cross_account_allow"] = publicAllow, publicDeny, crossAccountAllow
	if configured {
		attrs["evidence"].(map[string]any)["policy"] = "collected"
	} else {
		attrs["evidence"].(map[string]any)["policy"] = "not_configured"
	}
	return nil
}

func StorageSourceIPs(key string, raw any) []string {
	switch strings.ToLower(key) {
	case "qcs:ip", "sourceip", "volc:sourceip", "tos:sourceip":
	default:
		return nil
	}
	values, ok := raw.([]any)
	if !ok {
		values = []any{raw}
	}
	var addresses []string
	for _, value := range values {
		text, _ := value.(string)
		for _, entry := range strings.Split(text, ",") {
			entry = strings.TrimSpace(entry)
			if prefix, err := netip.ParsePrefix(entry); err == nil {
				addresses = append(addresses, prefix.Masked().String())
			} else if address, err := netip.ParseAddr(entry); err == nil && address.Zone() == "" {
				addresses = append(addresses, address.String())
			}
		}
	}
	slices.Sort(addresses)
	return slices.Compact(addresses)
}
