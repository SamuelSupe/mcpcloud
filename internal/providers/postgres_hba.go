package providers

import (
	"net/netip"
	"sort"
	"strings"

	"mcpcloud/internal/provider"
)

type postgresHBARecord struct {
	PriorityID                          *int `json:"PriorityId"`
	Type, Database, User, Address, Mask string
	Method                              string
}

func postgresHBAInput(req provider.NativeRequest, op string) (netip.Addr, string, string, error) {
	address, _ := nativeLiteral(req.Params, "client_ip")
	database, _ := nativeLiteral(req.Params, "database")
	user, _ := nativeLiteral(req.Params, "database_user")
	clientIP, err := netip.ParseAddr(address)
	if err != nil || clientIP.Zone() != "" || !cloudRegionPattern.MatchString(database) || !cloudRegionPattern.MatchString(user) {
		return netip.Addr{}, "", "", &provider.Error{Code: "invalid_parameter", Operation: op, Message: "expected an exact IP address, database and database user"}
	}
	return clientIP, database, user, nil
}

func applyPostgresHBAEvidence(row map[string]any, rows []postgresHBARecord, clientIP netip.Addr, database, user string) {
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
		sort.Slice(rows, func(i, j int) bool { return *rows[i].PriorityID < *rows[j].PriorityID })
		tls = postgresHBADecision(rows, clientIP, database, user, true)
		clear = postgresHBADecision(rows, clientIP, database, user, false)
	}
	setPosture(row, "tls_hba_decision", tls)
	setPosture(row, "plaintext_hba_decision", clear)
	switch {
	case clear == "authentication_required" || clear == "authentication_not_required":
		setPosture(row, "hba_tls_required", false)
	case (tls == "authentication_required" || tls == "authentication_not_required") && (clear == "rejected" || clear == "no_match"):
		setPosture(row, "hba_tls_required", true)
	}
	row["attributes"].(map[string]any)["evidence"] = map[string]any{"hba_rule_order": databaseToggleEvidence(validOrder), "network_access": "not_collected", "database_login": "not_collected"}
}

func postgresHBADecision(rules []postgresHBARecord, address netip.Addr, database, user string, tls bool) string {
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
		dbMatch, dbKnown := postgresHBASelector(rule.Database, database, user, true)
		userMatch, userKnown := postgresHBASelector(rule.User, user, user, false)
		if dbKnown && !dbMatch || userKnown && !userMatch {
			continue
		}
		addressKnown := rule.Address == "all" && (rule.Mask == "" || rule.Mask == "null")
		addressMatch := addressKnown
		if cidr, err := netip.ParsePrefix(rule.Address); err == nil && (rule.Mask == "" || rule.Mask == "null") {
			addressMatch, addressKnown = cidr.Contains(address), true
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

func postgresHBASelector(raw, value, user string, database bool) (matches, known bool) {
	unknown := false
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		switch {
		case entry == "all", database && entry == "sameuser" && value == user:
			return true, true
		case database && (entry == "replication" || entry == "sameuser"):
			continue
		case database && (entry == "samerole" || entry == "samegroup"), !cloudRegionPattern.MatchString(entry):
			unknown = true
		case entry == value:
			return true, true
		}
	}
	return false, !unknown
}
