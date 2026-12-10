package tencent

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

type r2TencentRT func(*http.Request) (*http.Response, error)

func (f r2TencentRT) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestTencentSecurityGroupEmptyServiceTemplateAndAllEmptyPort(t *testing.T) {
	client := tencentGroupRuleClient{
		target: shared.GroupRuleTarget{Cloud: model.ProviderTencent, Profile: "tc-net", Account: "1000001", Region: "ap-guangzhou", Op: provider.TencentSecurityGroupRulesOperation},
	}

	// Standard Tencent API returns non-nil empty ServiceTemplate struct.
	tcpRows := client.policyRows("sg-1", "ingress", "1", tencentGroupPolicy{
		Action:          "ACCEPT",
		Protocol:        "TCP",
		Port:            "22",
		CidrBlock:       "0.0.0.0/0",
		ServiceTemplate: &struct{ ServiceId, ServiceGroupId string }{},
	})
	if len(tcpRows) != 1 {
		t.Fatalf("TCP rule with empty ServiceTemplate produced %d rows, want 1", len(tcpRows))
	}
	attrs := tcpRows[0]["attributes"].(map[string]any)
	if attrs["port_from"] != 22 || attrs["port_to"] != 22 || attrs["any_source_address"] != true {
		t.Fatalf("TCP rule lost port parsing: %#v", attrs)
	}

	// Protocol ALL with empty Port must produce 0..65535 instead of being dropped.
	allRows := client.policyRows("sg-1", "ingress", "1", tencentGroupPolicy{
		Action:          "ACCEPT",
		Protocol:        "ALL",
		Port:            "",
		CidrBlock:       "0.0.0.0/0",
		ServiceTemplate: &struct{ ServiceId, ServiceGroupId string }{},
	})
	if len(allRows) != 1 {
		t.Fatalf("ALL rule with empty Port produced %d rows, want 1", len(allRows))
	}
	allAttrs := allRows[0]["attributes"].(map[string]any)
	if allAttrs["port_from"] != 0 || allAttrs["port_to"] != 65535 {
		t.Fatalf("ALL rule ports = %v..%v, want 0..65535", allAttrs["port_from"], allAttrs["port_to"])
	}
}

func TestTencentCommonClientBlocksRedirectsAndEnforcesServices(t *testing.T) {
	orig := http.DefaultClient.Transport
	t.Cleanup(func() { http.DefaultClient.Transport = orig })

	followed := false
	http.DefaultClient.Transport = r2TencentRT(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "evil.example" {
			followed = true
		}
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": []string{"https://evil.example/steal"}},
			Body:       io.NopCloser(strings.NewReader("")),
		}, nil
	})

	cred := tencent.NewTokenCredential("id", "key", "sts-secret-token")
	client := newTencentCommonClient(cred, "ap-guangzhou", "cvm.tencentcloudapi.com")
	req := tchttp.NewCommonRequest("cvm", "2017-03-12", "DescribeInstances")
	resp := tchttp.NewCommonResponse()
	if err := client.Send(req, resp); err == nil {
		t.Fatal("expected Tencent client to fail on 302 redirect")
	}
	if followed {
		t.Fatal("Tencent client followed redirect and leaked X-TC-Token")
	}

	a := newTencentAdapter("tc-sec", config.Profile{
		Provider:   model.ProviderTencent,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"1000001"}},
		Regions:    []string{"ap-guangzhou"},
		Services:   []string{"cvm"},
	})
	for _, nr := range []provider.NativeRequest{
		{Operation: shared.TencentAuditOperation, Region: "ap-guangzhou", Params: map[string]any{"track_id": "123"}},
		{Operation: provider.TencentTKEEndpointStatusOperation, Region: "ap-guangzhou", Params: map[string]any{"cluster_id": "cls-123"}},
	} {
		if _, err := a.NativeRead(context.Background(), nr); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
			t.Fatalf("%s disallowed service err = %v, want scope_not_allowed", nr.Operation, err)
		}
	}
}
