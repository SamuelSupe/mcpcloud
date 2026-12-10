package providers

import (
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
)

// Property 12a: When client_ip or transport is absent, IP and SecureTransport conditions
// MUST evaluate to tosUnknown — never false-matching NotIpAddress or assuming insecure HTTP.
func TestPropertyPolicyConditionConservativeOnMissingContext(t *testing.T) {
	rng := rand.New(rand.NewPCG(12, 34))
	ops := []string{"IpAddress", "NotIpAddress", "ipaddress", "notipaddress"}
	cidrs := []string{"10.0.0.0/8", "0.0.0.0/0", "203.0.113.5", "2001:db8::/32"}
	for range 200 {
		op := ops[rng.IntN(len(ops))]
		cidr := cidrs[rng.IntN(len(cidrs))]
		got := shared.MatchTOSPolicyCondition(op, "tos:SourceIp", cidr, netip.Addr{}, false, false)
		if got != shared.TosUnknown {
			t.Fatalf("missing IP with op=%s cidr=%s returned %v, want tosUnknown", op, cidr, got)
		}
		for _, wantBool := range []any{true, false, "true", "false"} {
			gotT := shared.MatchTOSPolicyCondition("Bool", "tos:SecureTransport", wantBool, netip.MustParseAddr("1.2.3.4"), false, false)
			if gotT != shared.TosUnknown {
				t.Fatalf("missing transport with want=%v returned %v, want tosUnknown", wantBool, gotT)
			}
		}
	}
}

// Property 13: PostgreSQL HBA separate (Address, ContiguousMask) notation matches CIDR notation
// identically across random IPv4 addresses (including IPv4-mapped IPv6), non-contiguous masks
// always yield "unknown", and applyPostgresHBAEvidence never mutates caller input order.
func TestPropertyPostgresHBAMaskEquivalenceAndImmutability(t *testing.T) {
	rng := rand.New(rand.NewPCG(91, 92))
	for range 300 {
		bits := rng.IntN(33)
		var ipBytes [4]byte
		for i := range 4 {
			ipBytes[i] = byte(rng.IntN(256))
		}
		addr := netip.AddrFrom4(ipBytes)
		cidr := netip.PrefixFrom(addr, bits).Masked()
		// Build dotted netmask from prefix bits.
		var mask uint32
		if bits > 0 {
			mask = ^uint32(0) << (32 - bits)
		}
		maskStr := fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))

		var clientBytes [4]byte
		for i := range 4 {
			clientBytes[i] = byte(rng.IntN(256))
		}
		client := netip.AddrFrom4(clientBytes)
		clientMapped := netip.AddrFrom16([16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, clientBytes[0], clientBytes[1], clientBytes[2], clientBytes[3]})

		p1, p2 := 2, 1
		cidrRules := []shared.PostgresHBARecord{
			{PriorityID: &p1, Type: "host", Database: "all", User: "all", Address: cidr.String(), Method: "md5"},
			{PriorityID: &p2, Type: "hostssl", Database: "app", User: "alice", Address: cidr.String(), Method: "reject"},
		}
		maskRules := []shared.PostgresHBARecord{
			{PriorityID: &p1, Type: "host", Database: "all", User: "all", Address: cidr.Addr().String(), Mask: maskStr, Method: "md5"},
			{PriorityID: &p2, Type: "hostssl", Database: "app", User: "alice", Address: cidr.Addr().String(), Mask: maskStr, Method: "reject"},
		}
		origCopy := append([]shared.PostgresHBARecord(nil), maskRules...)
		rowCIDR := map[string]any{"attributes": map[string]any{}}
		rowMask := map[string]any{"attributes": map[string]any{}}
		rowMapped := map[string]any{"attributes": map[string]any{}}
		shared.ApplyPostgresHBAEvidence(rowCIDR, cidrRules, client, "app", "alice")
		shared.ApplyPostgresHBAEvidence(rowMask, maskRules, client, "app", "alice")
		shared.ApplyPostgresHBAEvidence(rowMapped, maskRules, clientMapped, "app", "alice")
		if !reflect.DeepEqual(maskRules, origCopy) {
			t.Fatal("applyPostgresHBAEvidence mutated caller input slice")
		}
		if !reflect.DeepEqual(rowCIDR["attributes"], rowMask["attributes"]) {
			t.Fatalf("CIDR (%s) vs Mask (%s %s) diverged for client %s: %v vs %v", cidr, cidr.Addr(), maskStr, client, rowCIDR["attributes"], rowMask["attributes"])
		}
		if !reflect.DeepEqual(rowCIDR["attributes"], rowMapped["attributes"]) {
			t.Fatalf("IPv4 vs IPv4-mapped IPv6 diverged for %s", client)
		}
	}
	// Non-contiguous netmask must yield unknown.
	p := 1
	bad := []shared.PostgresHBARecord{{PriorityID: &p, Type: "host", Database: "all", User: "all", Address: "10.0.0.0", Mask: "255.0.255.0", Method: "trust"}}
	if got := shared.PostgresHBADecision(bad, netip.MustParseAddr("10.0.0.1"), "db", "u", false); got != "unknown" {
		t.Fatalf("non-contiguous mask returned %q, want unknown", got)
	}
}

// Property 15: providerkit.SafeHTTPClient never follows HTTP redirects (protecting Bearer tokens).
func TestPropertySafeHTTPClientNeverFollowsRedirects(t *testing.T) {
	targetHit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/leak", code)
		}))
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api", nil)
		req.Header.Set("Authorization", "Bearer top-secret")
		resp, err := providerkit.SafeHTTPClient().Do(req)
		srv.Close()
		if err != nil {
			t.Fatalf("status %d: unexpected error %v", code, err)
		}
		resp.Body.Close()
		if resp.StatusCode != code {
			t.Fatalf("status %d: got %d, want unfollowed redirect", code, resp.StatusCode)
		}
		if targetHit {
			t.Fatalf("status %d: redirect target was hit, risking Bearer token leak", code)
		}
	}
}
