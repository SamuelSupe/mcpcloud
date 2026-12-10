package shared

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func TestOBSCOSPolicyActionAndPrincipalRegression(t *testing.T) {
	access := TosAnonymousContext{Ip: netip.MustParseAddr("198.51.100.1"), Secure: true, HasTransport: true}

	// P0: Huawei OBS Action ["obs:*"], ["obs:o*"], ["obs:GetObject"], ["GetObject"] must match GetObject.
	for _, action := range []string{"*", "obs:*", "OBS:*", "obs:o*", "obs:object:*", "obs:object:GetObject", "obs:GetObject", "GetObject", "Get*"} {
		st := StoragePolicyStatement{
			Effect:    "Allow",
			Principal: json.RawMessage(`{"ID":["*"]}`),
			Action:    StoragePolicyValues{action},
			Resource:  StoragePolicyValues{"mybucket/*"},
		}
		if got := MatchObjectRequestPolicy(model.ProviderHuawei, st, "mybucket/secret.txt", access, nil); got != TosMatch {
			t.Fatalf("Huawei OBS action %q: got %v, want TosMatch", action, got)
		}
	}
	// Non-matching Huawei actions must still not match.
	for _, action := range []string{"obs:bucket:*", "obs:object:PutObject", "PutObject"} {
		st := StoragePolicyStatement{
			Effect:    "Allow",
			Principal: json.RawMessage(`{"ID":["*"]}`),
			Action:    StoragePolicyValues{action},
			Resource:  StoragePolicyValues{"mybucket/*"},
		}
		if got := MatchObjectRequestPolicy(model.ProviderHuawei, st, "mybucket/secret.txt", access, nil); got != TosNoMatch {
			t.Fatalf("Huawei OBS non-get action %q: got %v, want TosNoMatch", action, got)
		}
	}

	// Tencent COS mixed-case Name/ prefix & mixed-case anyone principal must match.
	cosMixed := StoragePolicyStatement{
		Effect:    "Allow",
		Principal: json.RawMessage(`{"qcs":["QCS::cam::anyone:anyone"]}`),
		Action:    StoragePolicyValues{"Name/cos:GetObject"},
		Resource:  StoragePolicyValues{"qcs::cos:ap-guangzhou:uid/123:b-123/*"},
	}
	if got := MatchObjectRequestPolicy(model.ProviderTencent, cosMixed, "qcs::cos:ap-guangzhou:uid/123:b-123/file.txt", access, nil); got != TosMatch {
		t.Fatalf("Tencent COS mixed-case Name/ + QCS::cam::anyone:anyone: got %v, want TosMatch", got)
	}

	// Fail-closed: wildcarded/unrecognized principals must yield TosUnknown (never TosNoMatch).
	for _, tc := range []struct {
		cloud     model.Provider
		principal string
		action    string
		resource  string
		target    string
	}{
		{model.ProviderHuawei, `{"ID":["domain/*:user/*"]}`, "obs:object:GetObject", "b/*", "b/k"},
		{model.ProviderHuawei, `{"ID":["*/*"]}`, "obs:object:GetObject", "b/*", "b/k"},
		{model.ProviderTencent, `{"qcs":["qcs::cam::uin/*:*"]}`, "name/cos:GetObject", "qcs::cos:ap-guangzhou:uid/1:b-1/*", "qcs::cos:ap-guangzhou:uid/1:b-1/k"},
	} {
		st := StoragePolicyStatement{
			Effect:    "Allow",
			Principal: json.RawMessage(tc.principal),
			Action:    StoragePolicyValues{tc.action},
			Resource:  StoragePolicyValues{tc.resource},
		}
		if got := MatchObjectRequestPolicy(tc.cloud, st, tc.target, access, nil); got != TosUnknown {
			t.Fatalf("%s principal %s: got %v, want TosUnknown", tc.cloud, tc.principal, got)
		}
	}

	// Valid authenticated non-anonymous principals still return TosNoMatch.
	authHuawei := StoragePolicyStatement{
		Effect:    "Allow",
		Principal: json.RawMessage(`{"ID":["domain/abc123:user/u1"]}`),
		Action:    StoragePolicyValues{"obs:object:GetObject"},
		Resource:  StoragePolicyValues{"b/*"},
	}
	if got := MatchObjectRequestPolicy(model.ProviderHuawei, authHuawei, "b/k", access, nil); got != TosNoMatch {
		t.Fatalf("valid Huawei authenticated principal: got %v, want TosNoMatch", got)
	}
}

func TestTOSCaseInsensitiveActionMatching(t *testing.T) {
	access := TosAnonymousContext{Ip: netip.MustParseAddr("198.51.100.1"), Secure: true, HasTransport: true}
	for _, action := range []string{"tos:getobject", "TOS:GetObject", "TOS:*", "tos:get*"} {
		st := StoragePolicyStatement{
			Effect:    "Allow",
			Principal: json.RawMessage(`"*"`),
			Action:    StoragePolicyValues{action},
			Resource:  StoragePolicyValues{"trn:tos:::b/*"},
		}
		if got := MatchTOSStatement(st, "trn:tos:::b/k", access); got != TosMatch {
			t.Fatalf("TOS action %q: got %v, want TosMatch", action, got)
		}
	}
}

func TestSummarizeStoragePolicyNotPrincipalAndMutualExclusion(t *testing.T) {
	attrs := map[string]any{"evidence": map[string]any{}}
	notPrincipalAllow := []StoragePolicyStatement{{
		Effect:       "Allow",
		NotPrincipal: json.RawMessage(`["2100000001"]`),
		Action:       StoragePolicyValues{"tos:GetObject"},
	}}
	if err := SummarizeStoragePolicy(attrs, model.ProviderVolcengine, "2100000001", notPrincipalAllow, true); err != nil {
		t.Fatalf("SummarizeStoragePolicy: %v", err)
	}
	if attrs["policy_has_public_allow"] != true || attrs["policy_has_cross_account_allow"] != true {
		t.Fatalf("Allow+NotPrincipal must mark public & cross-account allow true, got %+v", attrs)
	}

	// Combined Principal + NotPrincipal must error.
	bad := []StoragePolicyStatement{{
		Effect:       "Allow",
		Principal:    json.RawMessage(`["*"]`),
		NotPrincipal: json.RawMessage(`["2100000001"]`),
		Action:       StoragePolicyValues{"tos:GetObject"},
	}}
	if err := SummarizeStoragePolicy(map[string]any{"evidence": map[string]any{}}, model.ProviderVolcengine, "2100000001", bad, true); err == nil {
		t.Fatal("expected error when statement combines Principal and NotPrincipal")
	}
}

func TestPostgresHBACIDRRejectsIPv4MappedIPv6(t *testing.T) {
	if _, ok := ParsePostgresHBACIDR("::ffff:192.0.2.0/120", ""); ok {
		t.Fatal("ParsePostgresHBACIDR must reject IPv4-mapped IPv6 CIDR")
	}
	p1, p2 := 1, 2
	rules := []PostgresHBARecord{
		{PriorityID: &p1, Type: "hostnossl", Database: "all", User: "all", Address: "::ffff:192.0.2.0/120", Method: "trust"},
		{PriorityID: &p2, Type: "hostnossl", Database: "all", User: "all", Address: "0.0.0.0/0", Method: "reject"},
	}
	decision := PostgresHBADecision(rules, netip.MustParseAddr("192.0.2.5"), "postgres", "app", false)
	if decision != "unknown" {
		t.Fatalf("PostgresHBADecision with priority-1 4-in-6 CIDR = %q, want unknown (fail closed)", decision)
	}
}

func TestRegionalPostureEnforcesServiceAllowlistAndNetworkIncludesENI(t *testing.T) {
	profile := config.Profile{
		Provider: model.ProviderAlibaba,
		Scopes:   config.Scopes{Accounts: []string{"1234567890"}},
		Regions:  []string{"cn-hangzhou"},
		Services: []string{"storage"}, // disallows rds and ecs/compute
	}
	dbOp := RegionalDatabaseSecurityOperation(model.ProviderAlibaba)
	if _, _, err := RegionalDatabaseSecurityTarget(provider.NativeRequest{
		Operation: dbOp.Name,
		Region:    "cn-hangzhou",
		Params:    map[string]any{"instance_id": "rm-123"},
	}, profile, "ali", dbOp); !HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("expected scope_not_allowed for disallowed RDS service, got %v", err)
	}
	if _, err := PlanRegionalDiskRead(profile, "ali", model.ProviderAlibaba, provider.NativeRequest{
		Operation: provider.AlibabaDiskPostureOperation,
		Region:    "cn-hangzhou",
		Params:    map[string]any{"disk_id": "d-123"},
	}); !HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("expected scope_not_allowed for disallowed disk service, got %v", err)
	}

	spec, ok := NativeProductFor(model.ProviderAWS, "aws.network.list_resources")
	if !ok || !slices.Contains(spec.Kinds, "network_interface") {
		t.Fatalf("aws.network.list_resources must include network_interface in Kinds: %+v", spec)
	}
}
