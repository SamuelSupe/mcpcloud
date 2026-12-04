package providers

import (
	"context"
	"net/netip"
	"net/url"
	"strings"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const awsRDSTLSOperation = "aws.rds.list_tls_parameters"
const azurePostgreSQLTLSOperation = "azure.dbforpostgresql.get_tls_configuration"
const azurePostgreSQLFirewallOperation = "azure.dbforpostgresql.list_firewall_rules"

func setDatabasePublicSourceDecision(row map[string]any, network string, tlsRequired any) {
	setPosture(row, "direct_public_network_decision", network)
	attrs := row["attributes"].(map[string]any)
	evidence, _ := attrs["evidence"].(map[string]any)
	if evidence == nil {
		evidence = map[string]any{}
		attrs["evidence"] = evidence
	}
	evidence["direct_public_plaintext_allowed_by_configuration"], evidence["database_login"] = "unavailable", "not_collected"
	switch {
	case network == "denied" || tlsRequired == true:
		setPosture(row, "direct_public_plaintext_allowed_by_configuration", false)
	case network == "allowed" && tlsRequired == false:
		setPosture(row, "direct_public_plaintext_allowed_by_configuration", true)
	default:
		return
	}
	evidence["direct_public_plaintext_allowed_by_configuration"] = "collected"
}

func awsRDSTLSOperationSpec() provider.Operation {
	op := operation(awsRDSTLSOperation, model.ProviderAWS, "rds", "List configured TLS controls in one DB parameter group; follow the cursor even if a page has no TLS controls", detailParameters("db_parameter_group_name"))
	op.RequestsPerRead = 2
	return op
}

func (a *awsAdapter) readRDSTLSParameters(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := awsRDSTLSOperationSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	name, err := awsDirectIdentifier(req, "db_parameter_group_name")
	if err != nil {
		return provider.Page{}, err
	}
	if !cloudRegionPattern.MatchString(name) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "a DB parameter group name is required"}
	}
	if req.RequestBudget == 1 {
		return provider.Page{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "RDS parameter reads require two requests"}
	}
	account, err := singleDetailAccount(a.profile, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := exactDetailRegion(req.Region, a.profile.Regions, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	cursor := networkRuleCursor{Profile: a.name, Scope: account + "/" + name, Region: region, Operation: op.Name}
	marker, err := cursor.decode(req.PageToken)
	if err != nil {
		return provider.Page{}, err
	}
	cfg, err := a.sdkConfig(ctx, region, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	page := provider.Page{Requests: 1}
	if err := verifyAWSCallerAccount(ctx, cfg, account, op.Name); err != nil {
		return page, err
	}
	page.Requests++
	response, err := rds.NewFromConfig(cfg).DescribeDBParameters(ctx, &rds.DescribeDBParametersInput{DBParameterGroupName: &name, MaxRecords: awsbase.Int32(int32(max(20, min(req.Limit, 100)))), Marker: awsOptionalString(marker)})
	if err != nil {
		return page, awsReadError(ctx, op.Name, "RDS parameter group", err)
	}
	for _, parameter := range response.Parameters {
		setting := awsbase.ToString(parameter.ParameterName)
		if setting != "rds.force_ssl" && setting != "require_secure_transport" {
			continue
		}
		row := newDeepDetailRow(a.Provider(), a.name, name+"/"+setting, setting, "rds", "AWS::RDS::DBParameterGroup", "database", "database", region, account)
		row["attributes"].(map[string]any)["parameter_group"] = name
		row["attributes"].(map[string]any)["parameter_source"] = awsbase.ToString(parameter.Source)
		setPostureBool(row, "transport_encryption_configured_required", tlsParameter(awsbase.ToString(parameter.ParameterValue)))
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(response.Parameters)
	page.NextToken = cursor.encode(awsbase.ToString(response.Marker))
	return page, nil
}

func tlsParameter(value string) *bool {
	switch strings.ToLower(value) {
	case "on", "true", "1", "yes":
		return awsbase.Bool(true)
	case "off", "false", "0", "no":
		return awsbase.Bool(false)
	default:
		return nil
	}
}

func azurePostgreSQLSecurityOperations() []provider.Operation {
	return []provider.Operation{
		operation(azurePostgreSQLTLSOperation, model.ProviderAzure, "dbforpostgresql", "Read require_secure_transport and pending restart status for an Azure PostgreSQL Flexible Server", detailParameters("subscription_id", "resource_group", "name")),
		operation(azurePostgreSQLFirewallOperation, model.ProviderAzure, "dbforpostgresql", "List configured IPv4 firewall ranges for an Azure PostgreSQL Flexible Server", detailParameters("subscription_id", "resource_group", "name")),
	}
}

func (a *azureAdapter) readPostgreSQLPublicSource(ctx context.Context, req provider.NativeRequest, row map[string]any, publicAccess string, source netip.Addr) provider.Page {
	page := oneDeepDetailPage(row)
	params := map[string]any{"subscription_id": req.Params["subscription_id"], "resource_group": req.Params["resource_group"], "name": req.Params["name"]}
	reads := azurePostgreSQLSecurityOperations()
	tlsOp, firewallOp := reads[0], reads[1]
	native := provider.NativeRequest{Params: params}
	recordIssue := func(err error, evidence string) {
		if page.Incomplete != nil {
			return
		}
		issue := &provider.Error{Code: "database_evidence_unavailable", Operation: req.Operation, ResourceID: stringValue(row["id"]), Message: evidence}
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
		for {
			firewall, err := read(firewallOp)
			if err != nil {
				recordIssue(err, "could not complete PostgreSQL firewall evidence")
				break
			}
			for _, rule := range firewall.Rows {
				fields := rule["attributes"].(map[string]any)
				start, _ := netip.ParseAddr(stringValue(fields["source_ipv4_start"]))
				end, _ := netip.ParseAddr(stringValue(fields["source_ipv4_end"]))
				if start.Compare(source) <= 0 && source.Compare(end) <= 0 {
					decision = "allowed"
					break
				}
			}
			if decision == "allowed" {
				break
			}
			if firewall.NextToken == "" {
				decision = "denied"
				break
			}
			if seen[firewall.NextToken] {
				recordIssue(invalidDatabaseResponse(req.Operation, "repeated firewall cursor"), "Azure repeated a PostgreSQL firewall continuation")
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
	setDatabasePublicSourceDecision(row, decision, tlsRequired)
	return page
}

func (a *azureAdapter) readPostgreSQLSecurity(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	segments := map[string]string{}
	for _, parameter := range []string{"subscription_id", "resource_group", "name"} {
		value, err := nativeLiteral(req.Params, parameter)
		if err != nil || !validAzureStorageSegment(value) {
			return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "subscription, group and server must identify one exact resource"}
		}
		segments[parameter] = value
	}
	sub, err := exactDetailScope(a.profile.Scopes.Subscriptions, segments["subscription_id"], op.Name, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	const arm = "https://management.azure.com"
	const version = "2025-08-01"
	group, name := segments["resource_group"], segments["name"]
	resourceID := "/subscriptions/" + sub + "/resourceGroups/" + group + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/" + name
	path := "/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(group) + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/" + url.PathEscape(name)
	var endpoint string
	if op.Name == azurePostgreSQLTLSOperation {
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
	if op.Name == azurePostgreSQLTLSOperation {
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
			return page, invalidDatabaseResponse(op.Name, "Azure returned a configuration outside the selected server")
		}
		row := newDeepDetailRow(a.Provider(), a.name, resourceID, name, "dbforpostgresql", "Microsoft.DBforPostgreSQL/flexibleServers", "database", "database", "global", sub)
		configured := tlsParameter(response.Properties.Value)
		setPostureBool(row, "transport_encryption_configured_required", configured)
		setPostureBool(row, "configuration_pending_restart", response.Properties.IsConfigPendingRestart)
		if response.Properties.IsConfigPendingRestart != nil && !*response.Properties.IsConfigPendingRestart {
			setPostureBool(row, "transport_encryption_required", configured)
		}
		return oneDeepDetailPage(row), nil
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
		return page, invalidDatabaseResponse(op.Name, "Azure returned invalid firewall rule pagination")
	}
	page.NextToken = response.NextLink
	for _, rule := range *response.Value {
		if !validAzureStorageSegment(rule.Name) || !strings.EqualFold(rule.ID, resourceID+"/firewallRules/"+rule.Name) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "Azure returned a firewall rule outside this server")
		}
		start, err1 := netip.ParseAddr(rule.Properties.StartIpAddress)
		end, err2 := netip.ParseAddr(rule.Properties.EndIpAddress)
		if err1 != nil || err2 != nil || !start.Is4() || !end.Is4() || start.Compare(end) > 0 {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op.Name, "Azure returned an invalid firewall IPv4 range")
		}
		row := newDeepDetailRow(a.Provider(), a.name, rule.ID, rule.Name, "dbforpostgresql", "Microsoft.DBforPostgreSQL/flexibleServers/firewallRules", "database", "network_rule", "global", sub)
		attrs := row["attributes"].(map[string]any)
		attrs["database_id"], attrs["source_ipv4_start"], attrs["source_ipv4_end"] = resourceID, start.String(), end.String()
		attrs["allows_azure_services"] = start.IsUnspecified() && end.IsUnspecified()
		attrs["any_source_address"] = start.IsUnspecified() && end.String() == "255.255.255.255"
		page.Rows = append(page.Rows, row)
	}
	page.Scanned = len(page.Rows)
	return page, nil
}
