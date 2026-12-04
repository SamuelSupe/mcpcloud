package providers

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"

	"mcpcloud/internal/provider"
)

type networkRuleCursor struct {
	Profile, Scope, Region, Operation, Token string
}

func (scope networkRuleCursor) decode(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	var saved networkRuleCursor
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Profile != scope.Profile || saved.Scope != scope.Scope || saved.Region != scope.Region || saved.Operation != scope.Operation || saved.Token == "" {
		return "", &provider.Error{Code: "invalid_cursor", Operation: scope.Operation, Message: "cursor does not match the profile, scope and region of this operation"}
	}
	return saved.Token, nil
}

func (scope networkRuleCursor) encode(token string) string {
	if token == "" {
		return ""
	}
	scope.Token = token
	raw, _ := json.Marshal(scope)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func anyNetworkAddress(values []string) bool {
	for _, item := range values {
		if item == "*" {
			return true
		}
		if cidr, err := netip.ParsePrefix(item); err == nil && cidr.Bits() == 0 {
			return true
		}
	}
	return false
}

func normalizeNetworkProtocol(value string) string {
	switch protocol := strings.ToLower(value); protocol {
	case "-1", "*":
		return "all"
	case "6":
		return "tcp"
	case "17":
		return "udp"
	case "1":
		return "icmp"
	case "58":
		return "icmpv6"
	default:
		return protocol
	}
}

func singleNetworkCIDR(values []string) string {
	if len(values) == 1 {
		if cidr, err := netip.ParsePrefix(values[0]); err == nil {
			return cidr.Masked().String()
		}
	}
	return ""
}

func networkPortSpan(value string) (int, int, bool) {
	if value == "*" {
		return 0, 65535, true
	}
	start, end, ranged := strings.Cut(value, "-")
	if !ranged {
		end = start
	}
	from, fromErr := strconv.ParseUint(start, 10, 16)
	to, toErr := strconv.ParseUint(end, 10, 16)
	return int(from), int(to), fromErr == nil && toErr == nil && from <= to
}
