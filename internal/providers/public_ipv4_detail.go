package providers

import (
	"net/netip"

	"mcpcloud/internal/provider"
)

var sharedIPv4Space = netip.MustParsePrefix("100.64.0.0/10")

func publicIPv4DetailParameters(names ...string) map[string]any {
	params := detailParameters(names...)
	params["client_public_ipv4"] = map[string]any{"type": "string", "description": "External client IPv4 address as observed by the public service endpoint"}
	return params
}

func publicIPv4DetailSource(params map[string]any, operation string) (netip.Addr, error) {
	value, present := params["client_public_ipv4"]
	if !present {
		return netip.Addr{}, nil
	}
	text, _ := value.(string)
	addr, err := netip.ParseAddr(text)
	if err != nil || !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() || sharedIPv4Space.Contains(addr) {
		return netip.Addr{}, &provider.Error{Code: "invalid_parameter", Operation: operation, Message: "client_public_ipv4 must be an external IPv4 address"}
	}
	return addr, nil
}
