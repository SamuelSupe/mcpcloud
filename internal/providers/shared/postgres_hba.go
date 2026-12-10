package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"net/netip"
	"sort"
	"strings"
)

type PostgresHBARecord struct {
	PriorityID                          *int `json:"PriorityId"`
	Type, Database, User, Address, Mask string
	Method                              string
}

func PostgresHBAInput(req provider.NativeRequest, op string) (netip.Addr, string, string, error) {
	address, _ := NativeLiteral(req.Params, "client_ip")
	database, _ := NativeLiteral(req.Params, "database")
	user, _ := NativeLiteral(req.Params, "database_user")
	clientIP, err := netip.ParseAddr(address)
	if err != nil || clientIP.Zone() != "" || !CloudRegionPattern.MatchString(database) || !CloudRegionPattern.MatchString(user) {
		return netip.Addr{}, "", "", &provider.Error{Code: "invalid_parameter", Operation: op, Message: "expected an exact IP address, database and database user"}
	}
	return clientIP, database, user, nil
}

func ApplyPostgresHBAEvidence(row map[string]any, rows []PostgresHBARecord, clientIP netip.Addr, database, user string) {
	validOrder := true
	seen := make(map[int]bool, len(rows))
	for _, rule := range rows {
		if rule.PriorityID == nil || *rule.PriorityID < 0 || *rule.PriorityID > 10000 || seen[*rule.PriorityID] {
			validOrder = false
			break
		}
		seen[*rule.PriorityID] = true
	}
	tls, clear := "unknown", "unknown"
	if validOrder {
		sorted := append([]PostgresHBARecord(nil), rows...)
		sort.Slice(sorted, func(i, j int) bool { return *sorted[i].PriorityID < *sorted[j].PriorityID })
		tls = PostgresHBADecision(sorted, clientIP.Unmap(), database, user, true)
		clear = PostgresHBADecision(sorted, clientIP.Unmap(), database, user, false)
	}
	SetPosture(row, "tls_hba_decision", tls)
	SetPosture(row, "plaintext_hba_decision", clear)
	switch {
	case clear == "authentication_required" || clear == "authentication_not_required":
		SetPosture(row, "hba_tls_required", false)
	case (tls == "authentication_required" || tls == "authentication_not_required") && (clear == "rejected" || clear == "no_match"):
		SetPosture(row, "hba_tls_required", true)
	}
	row["attributes"].(map[string]any)["evidence"] = map[string]any{"hba_rule_order": DatabaseToggleEvidence(validOrder), "network_access": "not_collected", "database_login": "not_collected"}
}

func PostgresHBADecision(rules []PostgresHBARecord, address netip.Addr, database, user string, tls bool) string {
	for _, rule := range rules {
		switch rule.Type {
		case "local":
			continue
		case "hostssl":
			if !tls {
				continue
			}
		case "hostnossl":
			if tls {
				continue
			}
		}
		dbMatch, dbKnown := PostgresHBASelector(rule.Database, database, user, true)
		userMatch, userKnown := PostgresHBASelector(rule.User, user, user, false)
		if dbKnown && !dbMatch || userKnown && !userMatch {
			continue
		}
		addressKnown := rule.Address == "all" && (rule.Mask == "" || rule.Mask == "null")
		addressMatch := addressKnown
		if !addressKnown {
			if cidr, ok := ParsePostgresHBACIDR(rule.Address, rule.Mask); ok {
				addressMatch, addressKnown = cidr.Contains(address.Unmap()), true
			}
		}
		if addressKnown && !addressMatch {
			continue
		}
		if !addressKnown || !dbKnown || !userKnown || (rule.Type != "host" && rule.Type != "hostssl" && rule.Type != "hostnossl") {
			return "unknown"
		}
		switch rule.Method {
		case "reject":
			return "rejected"
		case "md5", "scram-sha-256", "password", "ldap", "cert", "pam", "radius", "gss", "sspi", "ident":
			return "authentication_required"
		case "trust":
			return "authentication_not_required"
		default:
			return "unknown"
		}
	}
	return "no_match"
}

func PostgresHBASelector(raw, value, user string, database bool) (matches, known bool) {
	unknown := false
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		switch {
		case entry == "all", database && entry == "sameuser" && value == user:
			return true, true
		case database && (entry == "replication" || entry == "sameuser"):
			continue
		case database && (entry == "samerole" || entry == "samegroup"), !CloudRegionPattern.MatchString(entry):
			unknown = true
		case entry == value:
			return true, true
		}
	}
	return false, !unknown
}

// parsePostgresHBACIDR parses either CIDR notation (e.g. "10.0.0.0/8") with empty/"null" mask
// or separate address + contiguous netmask notation (e.g. "10.0.0.0" + "255.0.0.0").
func ParsePostgresHBACIDR(addrText, maskText string) (netip.Prefix, bool) {
	if maskText == "" || maskText == "null" {
		cidr, err := netip.ParsePrefix(addrText)
		if err != nil || cidr.Addr().Is4In6() {
			return netip.Prefix{}, false
		}
		return cidr, true
	}
	addr, err := netip.ParseAddr(addrText)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}
	mask, err := netip.ParseAddr(maskText)
	if err != nil || mask.Zone() != "" {
		return netip.Prefix{}, false
	}
	addr, mask = addr.Unmap(), mask.Unmap()
	if addr.BitLen() != mask.BitLen() {
		return netip.Prefix{}, false
	}
	bits, ok := ContiguousMaskBits(mask.AsSlice())
	if !ok {
		return netip.Prefix{}, false
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return netip.Prefix{}, false
	}
	return prefix, true
}

func ContiguousMaskBits(mask []byte) (int, bool) {
	bits := 0
	seenZero := false
	for _, b := range mask {
		for shift := 7; shift >= 0; shift-- {
			if (b>>shift)&1 == 1 {
				if seenZero {
					return 0, false
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return bits, true
}
