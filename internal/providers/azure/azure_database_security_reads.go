package azure

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/netip"
	"net/url"
	"strings"
)

func (a *azureAdapter) readPostgreSQLPublicSource(ctx context.Context, req provider.NativeRequest, row map[string]any, publicAccess string, source netip.Addr) provider.Page {
	page := shared.OneDeepDetailPage(row)
	params := map[string]any{"subscription_id": req.Params["subscription_id"], "resource_group": req.Params["resource_group"], "name": req.Params["name"]}
	reads := shared.AzurePostgreSQLSecurityOperations()
	tlsOp, firewallOp := reads[0], reads[1]
	native := provider.NativeRequest{Params: params}
	recordIssue := func(err error, evidence string) {
		if page.Incomplete != nil {
			return
		}
		issue := &provider.Error{Code: "database_evidence_unavailable", Operation: req.Operation, ResourceID: shared.StringValue(row["id"]), Message: evidence}
		if upstream, ok := err.(*provider.Error); ok {
			issue.Code, issue.Retryable = upstream.Code, upstream.Retryable
		}
		page.Incomplete = issue
	}
	read := func(op provider.Operation) (provider.Page, error) {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return provider.Page{}, &provider.Error{Code: "query_budget_exceeded"}
		}
		native.Operation = op.Name
		result, err := a.readPostgreSQLSecurity(ctx, native, op)
		page.Requests += result.Requests
		return result, err
	}
	decision := "unknown"
	switch strings.ToLower(publicAccess) {
	case "disabled":
		decision = "denied"
	case "enabled":
		seen := map[string]bool{}
		allowsAzure := false
		for {
			firewall, err := read(firewallOp)
			if err != nil {
				recordIssue(err, "could not complete PostgreSQL firewall evidence")
				break
			}
			for _, rule := range firewall.Rows {
				fields := rule["attributes"].(map[string]any)
				if fields["allows_azure_services"] == true {
					allowsAzure = true
				}
				start, _ := netip.ParseAddr(shared.StringValue(fields["source_ipv4_start"]))
				end, _ := netip.ParseAddr(shared.StringValue(fields["source_ipv4_end"]))
				if start.Compare(source) <= 0 && source.Compare(end) <= 0 {
					decision = "allowed"
					break
				}
			}
			if decision == "allowed" {
				break
			}
			if firewall.NextToken == "" {
				if !allowsAzure {
					decision = "denied"
				}
				break
			}
			if seen[firewall.NextToken] {
				recordIssue(shared.InvalidDatabaseResponse(req.Operation, "repeated firewall cursor"), "Azure repeated a PostgreSQL firewall continuation")
				break
			}
			seen[firewall.NextToken] = true
			native.PageToken = firewall.NextToken
		}
	}
	var tlsRequired any
	if decision != "denied" {
		native.PageToken = ""
		config, err := read(tlsOp)
		if err != nil {
			recordIssue(err, "could not read the applied PostgreSQL TLS setting")
		} else if len(config.Rows) == 1 {
			tls, _ := config.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
			tlsRequired = tls["transport_encryption_required"]
		}
	}
	shared.SetDatabasePublicSourceDecision(row, decision, tlsRequired)
	return page
}

func (a *azureAdapter) readPostgreSQLSecurity(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	segments := map[string]string{}
	for _, parameter := range []string{"subscription_id", "resource_group", "name"} {
		value, err := shared.NativeLiteral(req.Params, parameter)
		if err != nil || !validAzureStorageSegment(value) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "subscription, group and server must identify one exact resource"}
		}
		segments[parameter] = value
	}
	sub, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, segments["subscription_id"], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	const arm = "https://management.azure.com"
	const version = "2025-08-01"
	group, name := segments["resource_group"], segments["name"]
	resourceID := "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/" + name
	path := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(group) + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/" + url.PathEscape(name)
	var endpoint string
	if op.Name == shared.AzurePostgreSQLTLSOperation {
		if req.PageToken != "" {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "configuration parameters return one row"}
		}
		endpoint = arm + path + "/configurations/require_secure_transport?api-version=" + version
	} else {
		path += "/firewallRules"
		endpoint = arm + path + "?api-version=" + version
		if req.PageToken != "" {
			if !validAzureARMContinuation(req.PageToken, path, version) {
				return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "continuation does not match this server firewall"}
			}
			endpoint = req.PageToken
		}
	}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if op.Name == shared.AzurePostgreSQLTLSOperation {
		var response struct {
			ID         string
			Properties struct {
				Value                  string
				IsConfigPendingRestart *bool
			}
		}
		if err := azureDetailGET(ctx, endpoint, token, op.Name, &response); err != nil {
			return page, err
		}
		if !strings.EqualFold(response.ID, resourceID+"/configurations/require_secure_transport") {
			return page, shared.InvalidDatabaseResponse(op.Name, "Azure returned a configuration outside the selected server")
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, resourceID, name, "dbforpostgresql", "Microsoft.DBforPostgreSQL/flexibleServers", "database", "database", "global", sub)
		configured := shared.TlsParameter(response.Properties.Value)
		shared.SetPostureBool(row, "transport_encryption_configured_required", configured)
		shared.SetPostureBool(row, "configuration_pending_restart", response.Properties.IsConfigPendingRestart)
		if response.Properties.IsConfigPendingRestart != nil && !*response.Properties.IsConfigPendingRestart {
			shared.SetPostureBool(row, "transport_encryption_required", configured)
		}
		return shared.OneDeepDetailPage(row), nil
	}
	var response struct {
		Value *[]struct {
			ID, Name   string
			Properties struct{ StartIpAddress, EndIpAddress string }
		}
		NextLink string
	}
	if err := azureDetailGET(ctx, endpoint, token, op.Name, &response); err != nil {
		return page, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return page, shared.InvalidDatabaseResponse(op.Name, "Azure returned invalid firewall rule pagination")
	}
	page.NextToken = response.NextLink
	for _, rule := range *response.Value {
		if !validAzureStorageSegment(rule.Name) || !strings.EqualFold(rule.ID, resourceID+"/firewallRules/"+rule.Name) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "Azure returned a firewall rule outside this server")
		}
		start, err1 := netip.ParseAddr(rule.Properties.StartIpAddress)
		end, err2 := netip.ParseAddr(rule.Properties.EndIpAddress)
		if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() || start.Compare(end) > 0 {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op.Name, "Azure returned an invalid firewall IPv4 range")
		}
		row := shared.NewDeepDetailRow(a.Provider(), a.name, rule.ID, rule.Name, "dbforpostgresql", "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules", "database", "network_rule", "global", sub)
		attrs := row["attributes"].(map[string]any)
		attrs["database_id"], attrs["source_ipv4_start"], attrs["source_ipv4_end"] = resourceID, start.String(), end.String()
		attrs["allows_azure_services"] = start.IsUnspecified() && end.IsUnspecified()
		attrs["any_source_address"] = start.IsUnspecified() && end.String() == "255.255.255.255"
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
