package shared

import (
	"slices"
	"testing"
)

func TestStorageSourceIPsHandlesTOSSourceIPAndCaseInsensitiveKeys(t *testing.T) {
	for _, key := range []string{"tos:SourceIp", "tos:sourceip", "TOS:SOURCEIP", "qcs:ip", "QCS:IP", "SourceIp", "sourceip", "volc:SourceIp", "volc:sourceip"} {
		got := StorageSourceIPs(key, []any{"192.0.2.5/24", "198.51.100.7"})
		want := []string{"192.0.2.0/24", "198.51.100.7"}
		if !slices.Equal(got, want) {
			t.Fatalf("StorageSourceIPs(%q) = %v, want %v", key, got, want)
		}
	}
	if got := StorageSourceIPs("aws:PrincipalOrgID", "o-123"); len(got) != 0 {
		t.Fatalf("StorageSourceIPs(non-ip) = %v, want empty", got)
	}
}
