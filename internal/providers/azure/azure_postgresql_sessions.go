package azure

import (
	"context"
	"encoding/base64"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strconv"
	"strings"
)

func azurePostgreSQLSessionsSpec() provider.Operation {
	op := shared.Operation(provider.AzurePostgreSQLSessionsOperation, model.ProviderAzure, "dbforpostgresql", "Count observed client backend samples for one database and role OID on a Flexible Server in the last 24 hours", shared.DetailParameters("subscription_id", "resource_group", "name", "database", "role_oid"))
	return shared.OperationEvidence(op, "Microsoft.DBforPostgreSQL/flexibleServers/read Microsoft.Insights/logs/PGSQLPgStatActivitySessions/read", "attributes.posture.client_session_samples attributes.posture.latest_client_session_at attributes.posture.session_database attributes.posture.session_role_oid attributes.evidence")
}

func (a *azureAdapter) readPostgreSQLSessions(ctx context.Context, req provider.NativeRequest, op provider.Operation) (provider.Page, error) {
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, shared.DeepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one server session aggregate returns one row"}
	}
	if !shared.DatabasePostureAllowed(a.profile, op.Service) || !shared.AuditServiceAllowed(a.profile, "monitor") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow both database and monitoring reads"}
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	group, _ := shared.NativeLiteral(req.Params, "resource_group")
	name, _ := shared.NativeLiteral(req.Params, "name")
	db, _ := req.Params["database"].(string)
	role, _ := shared.NativeLiteral(req.Params, "role_oid")
	oid, err := strconv.ParseUint(role, 10, 32)
	if err != nil || oid == 0 || !validAzureStorageSegment(sub) || !validAzureStorageSegment(group) || !validAzureStorageSegment(name) || db == "" || len(db) > 63 || strings.ContainsRune(db, 0) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected a server, database name and positive numeric PostgreSQL role OID"}
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
		return provider.Page{}, err
	}
	// Reuse the exact server read to establish ownership and keep server configuration on telemetry failure.
	spec, _ := shared.DeepDetailFor(a.Provider(), "azure.dbforpostgresql.flexible_servers.get")
	page, err := a.readDeepDetail(ctx, provider.NativeRequest{Operation: spec.Operation, Region: req.Region, Params: map[string]any{"subscription_id": sub, "resource_group": group, "name": name}}, spec)
	if err != nil {
		return page, err
	}
	row := page.Rows[0]
	if _, err := verifyAzureResourceRegion(row["region"].(string), req.Region, a.profile.Regions, op.Name); err != nil {
		return provider.Page{Requests: page.Requests}, err
	}
	id := row["id"].(string)
	attrs := row["attributes"].(map[string]any)
	state, _ := attrs["evidence"].(map[string]any)
	if state == nil {
		state = map[string]any{}
		attrs["evidence"] = state
	}
	shared.SetPosture(row, "session_database", db)
	shared.SetPosture(row, "session_role_oid", oid)
	state["role_privileges"], state["negotiated_tls"] = "not_collected", "not_collected"
	if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
		err = &provider.Error{Code: "query_budget_exceeded"}
	} else {
		encode := base64.StdEncoding.EncodeToString
		query := "PGSQLPgStatActivitySessions | where _ResourceId =~ base64_decode_tostring('" + encode([]byte(id)) + "') and BackendType == 'client backend' and DatabaseName == base64_decode_tostring('" + encode([]byte(db)) + "') and UserId == " + strconv.FormatUint(oid, 10) + " | summarize event_count=count(), last_event_at=max(CollectionTime)"
		var count int64
		var last string
		count, last, err = a.azureLogAggregate(ctx, &page, op.Name, "https://api.loganalytics.azure.com/v1"+id+"/query", query, nil)
		if err == nil {
			shared.SetPosture(row, "client_session_samples", count)
			state["client_sessions"] = "no_samples"
			if count > 0 {
				shared.SetPosture(row, "latest_client_session_at", last)
				state["client_sessions"] = "collected"
			}
			return page, nil
		}
	}
	page.Incomplete = shared.AuditReadIssue(op.Name, id, "could not observe PostgreSQL client sessions", err)
	state["client_sessions"] = shared.StorageEvidenceState(page.Incomplete)
	return page, nil
}
