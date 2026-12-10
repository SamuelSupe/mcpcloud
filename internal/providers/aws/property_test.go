package aws

import (
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"math/rand/v2"
	"net/netip"
	"testing"
)

// Property 12b: Leading/trailing JSON whitespace around Principal and explicit `"NotPrincipal": null`
// never change AWS/COS/OBS/TOS policy evaluation outcomes, and COS action matching is case-insensitive.
func TestPropertyPolicyJSONWhitespaceNullAndCaseInvariance(t *testing.T) {
	rng := rand.New(rand.NewPCG(56, 78))
	ws := []string{"", " ", "\t", "\n  ", " \r\n\t "}
	src := netip.MustParseAddr("203.0.113.9")
	for range 100 {
		padL := ws[rng.IntN(len(ws))]
		padR := ws[rng.IntN(len(ws))]
		base := shared.StoragePolicyStatement{
			Effect:    "Allow",
			Principal: json.RawMessage(`{"AWS":"*"}`),
			Action:    shared.StoragePolicyValues{"s3:GetObject"},
			Resource:  shared.StoragePolicyValues{"arn:aws:s3:::b/k"},
		}
		padded := shared.StoragePolicyStatement{
			Effect:       "Allow",
			Principal:    json.RawMessage(padL + `{"AWS":"*"}` + padR),
			NotPrincipal: json.RawMessage(padL + `null` + padR),
			Action:       shared.StoragePolicyValues{"s3:GetObject"},
			Resource:     shared.StoragePolicyValues{"arn:aws:s3:::b/k"},
		}
		if awsAnonymousObjectStatement(base, "arn:aws:s3:::b/k", src, true) != shared.TosMatch {
			t.Fatal("baseline AWS policy should match")
		}
		if got := awsAnonymousObjectStatement(padded, "arn:aws:s3:::b/k", src, true); got != shared.TosMatch {
			t.Fatalf("whitespace/null NotPrincipal changed AWS policy result to %v", got)
		}

		// COS case-insensitive action + deterministic Principal map evaluation.
		cosActions := []string{"name/cos:GetObject", "name/cos:getobject", "COS:GETOBJECT", "cos:GetObject"}
		cosStmt := shared.StoragePolicyStatement{
			Effect:       "Deny",
			Principal:    json.RawMessage(`{"qcs":["*"],"unknown_kind":["x"]}`),
			NotPrincipal: json.RawMessage(`null`),
			Action:       shared.StoragePolicyValues{cosActions[rng.IntN(len(cosActions))]},
			Resource:     shared.StoragePolicyValues{"qcs::cos:ap-guangzhou:uid/123:b/k"},
		}
		ctx := shared.TosAnonymousContext{Ip: src, Secure: true, HasTransport: true}
		if got := shared.MatchObjectRequestPolicy(model.ProviderTencent, cosStmt, "qcs::cos:ap-guangzhou:uid/123:b/k", ctx, nil); got != shared.TosMatch {
			t.Fatalf("COS case/null/map evaluation failed: got %v, want tosMatch", got)
		}
	}
}
